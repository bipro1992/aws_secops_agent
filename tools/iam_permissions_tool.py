"""
IAM Permissions Assessment Tool
Checks permissions for specific IAM roles and users
"""

from strands import Agent, tool
from strands_tools import use_aws
import json
from datetime import datetime

# Internal IAM permissions agent
_iam_permissions_agent = Agent(
    tools=[use_aws],
    system_prompt="""You are an IAM permissions assessment expert. Analyze IAM roles and users for their permissions.

For IAM Roles, check:
1. Attached managed policies
2. Inline policies
3. Trust relationships
4. Permissions boundaries
5. Overly permissive permissions (wildcards)

For IAM Users, check:
1. Attached managed policies
2. Inline policies
3. Group memberships and their policies
4. Permissions boundaries
5. Overly permissive permissions (wildcards)

Provide clear assessment of:
- What permissions they have
- What services they can access
- Any security concerns (wildcards, admin access)
- Recommendations for least privilege

Return findings in structured format with resource name, permissions summary, and security concerns."""
)

@tool
def assess_iam_permissions(resource_name: str, resource_type: str = "role") -> str:
    """
    Assesses permissions for a specific IAM role or user.
    
    Args:
        resource_name: Name of the IAM role or user to assess
        resource_type: Type of resource - "role" or "user" (default: "role")
    
    Returns:
        JSON string with permissions assessment including policies, access level, and security concerns
    """
    
    resource_type_lower = resource_type.lower()
    if resource_type_lower not in ["role", "user"]:
        return json.dumps({
            "error": "Invalid resource_type. Must be 'role' or 'user'",
            "resource_name": resource_name
        })
    
    result = _iam_permissions_agent(f"""
Assess permissions for IAM {resource_type}: {resource_name}

Steps:
1. Get the {resource_type} details
2. List all attached managed policies
3. Get inline policies
4. {"Get trust relationships" if resource_type_lower == "role" else "List group memberships and their policies"}
5. Analyze for security concerns:
   - Wildcard permissions (Action: *, Resource: *)
   - Admin access (AdministratorAccess policy)
   - Overly broad permissions
6. Provide recommendations for least privilege

Format your response with:
- Resource: {resource_name}
- Type: {resource_type}
- Attached Policies: [list]
- Inline Policies: [list]
- Permissions Summary: [what they can do]
- Security Concerns: [any issues found]
- Recommendations: [improvements]
""")
    
    # Structure the findings
    findings = {
        "service": "IAM",
        "assessment_type": "permissions",
        "resource_name": resource_name,
        "resource_type": resource_type,
        "timestamp": datetime.utcnow().isoformat() + "Z",
        "assessment": str(result),
        "status": "completed"
    }
    
    return json.dumps(findings, indent=2)


if __name__ == "__main__":
    # Test the tool
    print("Testing IAM Permissions Assessment Tool...")
    print("=" * 60)
    
    # Example: Assess a role
    result = assess_iam_permissions("MyAppRole", "role")
    print(result)
