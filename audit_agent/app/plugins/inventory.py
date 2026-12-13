"""Whole-account discovery.

1. List every resource in the region: AWS Resource Explorer when an index exists,
   otherwise the Resource Groups Tagging API (tagged resources only).
2. Read the configuration of each resource type through the Cloud Control API, which
   returns one consistent JSON shape for hundreds of AWS resource types.
All calls are read-only. Configuration is redacted by the engine before it is stored
or sent to Claude.
"""
import json

from botocore.exceptions import ClientError

from app import config
from app.aws import client, describe_error
from app.discovery.types import FALLBACK_REGIONAL_TYPES, GLOBAL_TYPES, SKIP_DETAIL_TYPES
from app.models import Evidence
from app.plugins.base import AuditPlugin, RegionalAuditPlugin

UNSUPPORTED_CODES = {
    "UnsupportedActionException", "TypeNotFoundException", "GeneralServiceException",
    "InvalidRequestException", "HandlerInternalFailureException",
}


def aws_service_of(cfn_type: str | None, arn: str | None = None) -> str:
    if cfn_type and cfn_type.count("::") == 2:
        return cfn_type.split("::")[1].lower()
    if arn and arn.startswith("arn:"):
        parts = arn.split(":")
        if len(parts) > 2:
            return parts[2]
    return "unknown"


def _arn_type(arn: str) -> str:
    parts = arn.split(":", 5)
    if len(parts) < 6:
        return "unknown"
    resource = parts[5]
    kind = resource.split("/")[0].split(":")[0] if ("/" in resource or ":" in resource) else ""
    return f"{parts[2]}:{kind}" if kind else parts[2]


class _Budget:
    """Caps the total number of configuration items collected in one audit."""

    def __init__(self, context):
        self.context = context
        if not hasattr(context, "inventory_items"):
            context.inventory_items = 0

    def take(self) -> bool:
        if self.context.inventory_items >= config.DISCOVERY_MAX_INVENTORY_ITEMS:
            return False
        self.context.inventory_items += 1
        return True


def list_region_resources(session, region):
    """Return (resources, source, note). Each resource: {arn, cfn_type, resource_type, region}."""
    try:
        rex = client(session, "resource-explorer-2", region)
        resources = []
        for page in rex.get_paginator("list_resources").paginate(
            Filters={"FilterString": f"region:{region}"}
        ):
            for item in page.get("Resources", []):
                resources.append({
                    "arn": item.get("Arn"),
                    "cfn_type": item.get("CfnResourceType"),
                    "resource_type": item.get("ResourceType"),
                    "region": item.get("Region") or region,
                })
        return resources, "ResourceExplorer.ListResources", None
    except ClientError as exc:
        note = f"Resource Explorer unavailable ({describe_error(exc)}); used the Tagging API, which only lists tagged resources."
    tagging = client(session, "resourcegroupstaggingapi", region)
    resources = []
    for page in tagging.get_paginator("get_resources").paginate():
        for item in page.get("ResourceTagMappingList", []):
            arn = item.get("ResourceARN")
            resources.append({"arn": arn, "cfn_type": None, "resource_type": _arn_type(arn or ""), "region": region})
    return resources, "ResourceGroupsTaggingAPI.GetResources", note


def describe_type(session, region, cfn_type, budget):
    """Read up to DISCOVERY_MAX_RESOURCES_PER_TYPE configurations of one type."""
    cc = client(session, "cloudcontrol", region)
    items, truncated = [], False
    for page in cc.get_paginator("list_resources").paginate(TypeName=cfn_type):
        for desc in page.get("ResourceDescriptions", []):
            if len(items) >= config.DISCOVERY_MAX_RESOURCES_PER_TYPE or not budget.take():
                truncated = True
                break
            identifier = desc.get("Identifier")
            props = _load(desc.get("Properties"))
            if len(props) <= 2 and identifier:
                # Some types list identifiers only; read the full configuration.
                try:
                    full = cc.get_resource(TypeName=cfn_type, Identifier=identifier)
                    props = _load(full.get("ResourceDescription", {}).get("Properties")) or props
                except ClientError:
                    pass
            items.append({"identifier": identifier, "properties": props})
        if truncated:
            break
    return items, truncated


def _load(raw):
    if not raw:
        return {}
    try:
        value = json.loads(raw)
        return value if isinstance(value, dict) else {"value": value}
    except (TypeError, ValueError):
        return {}


def _describe_types(context, region, types, out):
    budget = _Budget(context)
    errors, unsupported, truncated_types = {}, [], []
    for cfn_type in types:
        try:
            items, truncated = describe_type(context.session, region, cfn_type, budget)
        except ClientError as exc:
            code = describe_error(exc)
            if code in UNSUPPORTED_CODES:
                unsupported.append(cfn_type)
            else:
                errors[cfn_type] = code
            continue
        if truncated:
            truncated_types.append(cfn_type)
        for item in items:
            out.append(Evidence(
                evidence_id=f"cc:{region}:{cfn_type}:{item['identifier']}",
                service="inventory", resource_type="configuration",
                resource_id=str(item["identifier"]), region=region,
                source="CloudControl.ListResources/GetResource",
                data={"cfn_type": cfn_type, "aws_service": aws_service_of(cfn_type),
                      "properties": item["properties"]},
            ))
    return errors, unsupported, truncated_types


class InventoryPlugin(RegionalAuditPlugin):
    name = "inventory"

    def collect_region(self, context, region):
        out = []
        resources, source, note = list_region_resources(context.session, region)
        counts = {}
        for res in resources:
            key = res["cfn_type"] or res["resource_type"] or "unknown"
            counts[key] = counts.get(key, 0) + 1
            out.append(Evidence(
                evidence_id=f"inv:{res['arn']}", service="inventory", resource_type="resource",
                resource_id=res["arn"] or "unknown", region=res["region"], source=source,
                data={"cfn_type": res["cfn_type"], "resource_type": res["resource_type"],
                      "aws_service": aws_service_of(res["cfn_type"], res["arn"])},
            ))
        if source.startswith("ResourceExplorer"):
            present = sorted({r["cfn_type"] for r in resources if r["cfn_type"]} - SKIP_DETAIL_TYPES)
            types = present[: config.DISCOVERY_MAX_TYPES_PER_REGION]
        else:
            types = FALLBACK_REGIONAL_TYPES
        errors, unsupported, truncated_types = _describe_types(context, region, types, out)
        out.append(Evidence(
            evidence_id=f"inv:summary:{region}", service="inventory", resource_type="region-summary",
            resource_id=f"inventory:{region}", region=region, source=source,
            data={"discovery_source": source, "note": note, "resource_count": len(resources),
                  "resource_counts_by_type": dict(sorted(counts.items())),
                  "types_described": types, "detail_errors": errors,
                  "unsupported_types": unsupported, "truncated_types": truncated_types},
        ))
        return out


class GlobalInventoryPlugin(AuditPlugin):
    name = "inventory-global"
    is_global = True

    def collect(self, context):
        out = []
        errors, unsupported, truncated = _describe_types(context, "us-east-1", GLOBAL_TYPES, out)
        for item in out:
            item.region = None
        out.append(Evidence(
            evidence_id="inv:summary:global", service="inventory", resource_type="region-summary",
            resource_id="inventory:global", region=None, source="CloudControl.ListResources",
            data={"discovery_source": "CloudControl (global types)", "types_described": GLOBAL_TYPES,
                  "detail_errors": errors, "unsupported_types": unsupported, "truncated_types": truncated},
        ))
        return out
