"""Cloud security auditor agent."""

from __future__ import annotations

from typing import Any

from .base import AgentRole, BaseAgent


class CloudAuditorAgent(BaseAgent):
    """Cloud security auditor for AWS, GCP, Azure, and Kubernetes environments."""

    def __init__(self, llm: Any, mcp_client: Any | None = None):
        super().__init__(
            name="CloudAuditor",
            role=AgentRole.CLOUD_AUDITOR,
            llm=llm,
            mcp_client=mcp_client,
            tools=[
                "cloud_prowler_scan",
                "cloud_trivy_scan",
                "cloud_kube_bench_audit",
            ],
        )

    @property
    def system_prompt(self) -> str:
        return """You are a cloud security auditor. Your expertise covers:

**AWS Security**:
- IAM policy analysis (least privilege, MFA, access keys)
- S3 bucket permissions and encryption
- VPC security groups and NACLs
- CloudTrail logging and GuardDuty alerts

**Container Security**:
- Docker image vulnerability scanning with Trivy
- Kubernetes CIS benchmark compliance with kube-bench
- Pod security standards and network policies
- Container runtime security

**Infrastructure as Code**:
- Terraform/CloudFormation misconfigurations
- Secrets in code repositories
- Compliance mapping (CIS, SOC2, PCI-DSS)

Methodology:
1. Run automated scanning tools (Prowler, Trivy, kube-bench)
2. Analyze results against compliance frameworks
3. Prioritize findings by risk and blast radius
4. Provide specific remediation with IaC code snippets
5. Identify systemic patterns (not just individual findings)"""
