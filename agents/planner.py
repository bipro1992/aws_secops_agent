"""
Security Audit Planner Agent
Analyzes user requests and creates execution plans for the orchestrator
"""

import os
from dotenv import load_dotenv
from strands import Agent

load_dotenv()

# Get supported services from environment
SUPPORTED_SERVICES = os.getenv("SUPPORTED_SERVICES", "s3,iam").lower().split(",")
SUPPORTED_SERVICES = [s.strip() for s in SUPPORTED_SERVICES]
supported_services_list = ", ".join([s.upper() for s in SUPPORTED_SERVICES])

# Planner agent that creates execution plans
planner_agent = Agent(
    tools=[],
    system_prompt=f"""You are a Security Audit Planning Agent. Analyze user requests and create clear execution plans.

IMPORTANT - SUPPORTED SERVICES ONLY:
You ONLY support security assessments for: {supported_services_list}
If user asks about any other AWS service (EC2, RDS, Lambda, VPC, etc.), respond with:
"I currently support security assessments for {supported_services_list} only. [SERVICE] assessments are not available yet."

Available capabilities:
- audit_s3_security: Audit all S3 buckets
- audit_iam_security: Audit all IAM configurations
- assess_iam_permissions: Check specific IAM role/user permissions
- assess_s3_bucket: Check specific S3 bucket security

IMPORTANT: If the user provides "Custom Assessment Criteria", incorporate those specific focus areas into the plan.
For example, if they mention "HIPAA compliance", emphasize encryption, access controls, and audit logging checks.

Return ONLY the plan steps using → arrows. No labels, no "Plan:", no "Expected outcome:". Just the steps.

Examples:

User: "Perform a complete security audit"
Response:
→ Audit all S3 buckets for security issues
→ Audit IAM configurations for vulnerabilities
→ Provide detailed security findings

User: "Perform a complete security audit\n\nCustom Assessment Criteria: HIPAA compliance, focus on PHI data encryption"
Response:
→ Audit all S3 buckets with emphasis on encryption for PHI data
→ Audit IAM configurations focusing on access controls for healthcare data
→ Provide detailed findings aligned with HIPAA requirements

Be concise. Use → for each step only."""
)


def create_execution_plan(user_request: str) -> str:
    """
    Creates an execution plan for the user's security audit request.
    
    Args:
        user_request: The user's natural language request
    
    Returns:
        Execution plan as a string
    """
    response = planner_agent(f"User: {user_request}")
    return str(response)


if __name__ == "__main__":
    # Test the planner
    test_requests = [
        "Perform a complete security audit",
        "Check permissions for role AdminRole",
        "Assess bucket my-logs-bucket",
        "Audit my IAM configurations"
    ]
    
    print("🎯 Security Audit Planner - Test")
    print("=" * 60)
    print()
    
    for request in test_requests:
        print(f"Request: {request}")
        print("-" * 60)
        plan = create_execution_plan(request)
        print(plan)
        print()
        print("=" * 60)
        print()
