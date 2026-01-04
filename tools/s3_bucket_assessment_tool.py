"""
S3 Bucket Specific Security Assessment Tool
Checks security details for a specific S3 bucket
"""

from strands import Agent, tool
from strands_tools import use_aws
import json
from datetime import datetime

# Individual S3 bucket check tools
@tool
def check_bucket_encryption(bucket_name: str) -> str:
    """Check encryption configuration for S3 bucket"""
    agent = Agent(tools=[use_aws])
    result = agent(f"Get encryption configuration for S3 bucket {bucket_name}")
    return str(result)

@tool
def check_bucket_public_access(bucket_name: str) -> str:
    """Check public access block settings for S3 bucket"""
    agent = Agent(tools=[use_aws])
    result = agent(f"Get public access block configuration for S3 bucket {bucket_name}")
    return str(result)

@tool
def check_bucket_versioning(bucket_name: str) -> str:
    """Check versioning status for S3 bucket"""
    agent = Agent(tools=[use_aws])
    result = agent(f"Get versioning status for S3 bucket {bucket_name}")
    return str(result)

@tool
def check_bucket_logging(bucket_name: str) -> str:
    """Check logging configuration for S3 bucket"""
    agent = Agent(tools=[use_aws])
    result = agent(f"Get logging configuration for S3 bucket {bucket_name}")
    return str(result)

@tool
def check_bucket_policy(bucket_name: str) -> str:
    """Check bucket policy for S3 bucket"""
    agent = Agent(tools=[use_aws])
    result = agent(f"Get bucket policy for S3 bucket {bucket_name} and analyze for security issues")
    return str(result)

# Internal S3 bucket assessment agent with specialized tools
_s3_bucket_agent = Agent(
    tools=[
        check_bucket_encryption,
        check_bucket_public_access,
        check_bucket_versioning,
        check_bucket_logging,
        check_bucket_policy
    ],
    system_prompt="""You are an S3 bucket security assessment expert. Use available tools to analyze bucket security.

Available tools:
- check_bucket_encryption: Get encryption configuration
- check_bucket_public_access: Get public access block settings
- check_bucket_versioning: Get versioning status
- check_bucket_logging: Get logging configuration
- check_bucket_policy: Get and analyze bucket policy

For each bucket assessment:
1. Call check_bucket_public_access to verify public access is blocked
2. Call check_bucket_encryption to verify encryption is enabled
3. Call check_bucket_versioning to check if versioning is enabled
4. Call check_bucket_logging to check if logging is configured
5. Call check_bucket_policy to analyze bucket policy for security issues

Assign severity:
- CRITICAL: Public access enabled, no encryption
- HIGH: Versioning disabled, no logging
- MEDIUM: Weak configurations
- LOW: Missing optional features

Provide detailed assessment with specific configuration values and clear recommendations."""
)

@tool
def assess_s3_bucket(bucket_name: str) -> str:
    """
    Assesses security configuration for a specific S3 bucket.
    
    Args:
        bucket_name: Name of the S3 bucket to assess
    
    Returns:
        JSON string with detailed security assessment including configurations and recommendations
    """
    
    result = _s3_bucket_agent(f"""
Perform detailed security assessment for S3 bucket: {bucket_name}

Use the available tools to check:
1. Public access block configuration
2. Encryption settings
3. Versioning status
4. Logging configuration
5. Bucket policy

For each check, identify security issues and assign severity level.
Provide specific recommendations for any issues found.
""")
    
    # Structure the findings
    findings = {
        "service": "S3",
        "assessment_type": "bucket_security",
        "bucket_name": bucket_name,
        "timestamp": datetime.utcnow().isoformat() + "Z",
        "assessment": str(result),
        "status": "completed"
    }
    
    return json.dumps(findings, indent=2)


if __name__ == "__main__":
    # Test the tool
    print("Testing S3 Bucket Security Assessment Tool...")
    print("=" * 60)
    
    # Example: Assess a bucket
    result = assess_s3_bucket("my-test-bucket")
    print(result)
