from app.plugins.base import RegionalAuditPlugin
from app.models import Evidence
from app.aws import client

class LambdaPlugin(RegionalAuditPlugin):
    name = "lambda"

    def collect_region(self, context, region):
        out = []
        lam = client(context.session, "lambda", region)
        for page in lam.get_paginator("list_functions").paginate():
            for fn in page.get("Functions", []):
                out.append(Evidence(
                    evidence_id=f"lambda:{region}:{fn['FunctionArn']}",
                    service="lambda", resource_type="function",
                    resource_id=fn["FunctionArn"], region=region,
                    source="Lambda.ListFunctions",
                    data={"runtime": fn.get("Runtime"),
                          "last_modified": fn.get("LastModified"),
                          "kms_key_arn": fn.get("KMSKeyArn"),
                          "tracing_mode": fn.get("TracingConfig", {}).get("Mode"),
                          "architectures": fn.get("Architectures", [])}
                ))
        return out
