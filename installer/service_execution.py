"""Explicit execution admission for native collaboration service profiles.

Pure planning and retained executors remain independent. Parsing a profile does
not grant execution, and admitting native-v1 does not establish runtime readiness
or qualify a deployment.
"""

EXECUTABLE_SERVICE_PROFILES = frozenset({"native-v1"})


def require_services_execution(config):
    profile = getattr(config, "service_profile", "")
    if profile and profile not in EXECUTABLE_SERVICE_PROFILES:
        raise ValueError(
            "Native collaboration services are available for planning only until "
            "their guarded deployment, network, lifecycle and verification "
            "integration is complete; no service installation was started"
        )
