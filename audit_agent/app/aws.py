import re

import boto3
from botocore.config import Config
from botocore.credentials import RefreshableCredentials
from botocore.exceptions import BotoCoreError, ClientError
from botocore.session import get_session

from app import config

AWS_CONFIG = Config(
    retries={"max_attempts": 8, "mode": "adaptive"},
    user_agent_extra="aws-account-audit-agent/0.2",
)

ROLE_ARN_PATTERN = re.compile(r"^arn:aws[a-zA-Z-]*:iam::\d{12}:role/[\w+=,.@/-]{1,512}$")


class AwsLoginError(Exception):
    """The configured AWS login could not produce usable credentials.

    The message is safe to show to the operator: it never contains secrets.
    """


def available_profiles() -> list[str]:
    """Named profiles in the shared AWS config/credentials files, SSO profiles included."""
    return sorted(boto3.Session().available_profiles)


def login_settings() -> dict:
    """Describe how the app logs in to AWS, without exposing any secret."""
    return {
        "profile": config.AWS_PROFILE or None,
        "role_arn": config.AUDIT_ROLE_ARN or None,
        "external_id_configured": bool(config.AUDIT_EXTERNAL_ID),
        "default_region": config.AWS_REGION or None,
        "available_profiles": available_profiles(),
    }


def _base_session(profile_name, region):
    if profile_name:
        if profile_name not in available_profiles():
            raise AwsLoginError(f"AWS profile '{profile_name}' is not configured on this host.")
        return boto3.Session(profile_name=profile_name, region_name=region)
    return boto3.Session(region_name=region)


def _assume_role_session(base, role_arn, external_id, region):
    if not ROLE_ARN_PATTERN.match(role_arn):
        raise AwsLoginError("AUDIT_ROLE_ARN is not a valid IAM role ARN.")
    sts = base.client("sts", config=AWS_CONFIG)

    def refresh():
        params = {
            "RoleArn": role_arn,
            "RoleSessionName": config.AUDIT_ROLE_SESSION_NAME,
            "DurationSeconds": config.AUDIT_ROLE_DURATION_SECONDS,
        }
        if external_id:
            params["ExternalId"] = external_id
        creds = sts.assume_role(**params)["Credentials"]
        return {
            "access_key": creds["AccessKeyId"],
            "secret_key": creds["SecretAccessKey"],
            "token": creds["SessionToken"],
            "expiry_time": creds["Expiration"].isoformat(),
        }

    # Refreshable credentials let a long multi-region scan outlive one role session.
    credentials = RefreshableCredentials.create_from_metadata(
        metadata=refresh(), refresh_using=refresh, method="sts-assume-role"
    )
    botocore_session = get_session()
    botocore_session._credentials = credentials
    if region:
        botocore_session.set_config_variable("region", region)
    return boto3.Session(botocore_session=botocore_session)


def _friendly_botocore_error(exc):
    name = type(exc).__name__
    if name in ("NoCredentialsError", "PartialCredentialsError"):
        return "No AWS credentials found. Run 'aws sso login' or 'aws configure', or set AWS_PROFILE."
    if name in ("SSOTokenLoadError", "UnauthorizedSSOTokenError", "TokenRetrievalError"):
        return "The AWS SSO session has expired. Run 'aws sso login --profile <profile>' and retry."
    if name == "ProfileNotFound":
        return "The selected AWS profile was not found on this host."
    return f"AWS login failed ({name})."


def make_session(profile_name=None):
    """Create the boto3 session used for audits and Security Hub calls.

    Uses the given profile, else AWS_PROFILE, else the default credential chain
    (env vars, SSO, instance/task role). If AUDIT_ROLE_ARN is set, that identity
    then assumes the audit role. Raises AwsLoginError with an operator-safe message.
    """
    profile = profile_name or config.AWS_PROFILE or None
    region = config.AWS_REGION or None
    try:
        session = _base_session(profile, region)
        if config.AUDIT_ROLE_ARN:
            session = _assume_role_session(
                session, config.AUDIT_ROLE_ARN, config.AUDIT_EXTERNAL_ID or None, region
            )
        return session
    except AwsLoginError:
        raise
    except ClientError as exc:
        code = exc.response.get("Error", {}).get("Code", "Unknown")
        raise AwsLoginError(
            f"AWS rejected the role assumption ({code}). Check the role trust policy and permissions."
        ) from None
    except BotoCoreError as exc:
        raise AwsLoginError(_friendly_botocore_error(exc)) from None


def get_identity(session):
    try:
        return session.client("sts", config=AWS_CONFIG).get_caller_identity()
    except ClientError as exc:
        code = exc.response.get("Error", {}).get("Code", "Unknown")
        raise AwsLoginError(f"AWS rejected the credentials ({code}).") from None
    except BotoCoreError as exc:
        raise AwsLoginError(_friendly_botocore_error(exc)) from None


def discover_regions(session) -> list[str]:
    ec2 = session.client("ec2", region_name=session.region_name or "us-east-1", config=AWS_CONFIG)
    response = ec2.describe_regions(AllRegions=False)
    return sorted(r["RegionName"] for r in response.get("Regions", []))


def client(session, service: str, region: str | None = None):
    return session.client(service, region_name=region, config=AWS_CONFIG)


def describe_error(exc: Exception) -> str:
    """Short, secret-free label for a collection error."""
    if isinstance(exc, ClientError):
        return exc.response.get("Error", {}).get("Code", "ClientError")
    return type(exc).__name__
