"""
Security Findings Analyzer Tool
Aggregates findings from multiple security audits and calculates risk scores
"""

from strands import tool
import json
import re
from datetime import datetime

@tool
def analyze_findings(s3_findings: str, iam_findings: str) -> str:
    """
    Analyzes security findings from S3 and IAM audits.
    Calculates overall security score and prioritizes issues.
    
    Args:
        s3_findings: JSON string from S3 audit
        iam_findings: JSON string from IAM audit
    
    Returns:
        JSON string with analysis including security score, risk summary, and prioritized findings
    """
    
    # Parse findings
    s3_data = json.loads(s3_findings)
    iam_data = json.loads(iam_findings)
    
    # Extract findings text
    s3_text = s3_data.get('findings', '')
    iam_text = iam_data.get('findings', '')
    
    # Count severity levels using regex
    def count_severity(text):
        critical = len(re.findall(r'Severity:\s*CRITICAL', text, re.IGNORECASE))
        high = len(re.findall(r'Severity:\s*HIGH', text, re.IGNORECASE))
        medium = len(re.findall(r'Severity:\s*MEDIUM', text, re.IGNORECASE))
        low = len(re.findall(r'Severity:\s*LOW', text, re.IGNORECASE))
        return critical, high, medium, low
    
    s3_critical, s3_high, s3_medium, s3_low = count_severity(s3_text)
    iam_critical, iam_high, iam_medium, iam_low = count_severity(iam_text)
    
    # Total counts
    total_critical = s3_critical + iam_critical
    total_high = s3_high + iam_high
    total_medium = s3_medium + iam_medium
    total_low = s3_low + iam_low
    total_findings = total_critical + total_high + total_medium + total_low
    
    # Calculate security score (0-100)
    # Perfect score = 100, deduct points for findings
    score = 100
    score -= (total_critical * 20)  # -20 per critical
    score -= (total_high * 10)      # -10 per high
    score -= (total_medium * 5)     # -5 per medium
    score -= (total_low * 2)        # -2 per low
    score = max(0, score)  # Don't go below 0
    
    # Determine risk level
    if score >= 80:
        risk_level = "LOW"
    elif score >= 60:
        risk_level = "MEDIUM"
    elif score >= 40:
        risk_level = "HIGH"
    else:
        risk_level = "CRITICAL"
    
    # Determine compliance status
    compliance_status = "COMPLIANT" if total_critical == 0 and total_high == 0 else "NON-COMPLIANT"
    
    # Generate recommendations
    recommendations = []
    if total_critical > 0:
        recommendations.append("🔴 URGENT: Address all CRITICAL findings immediately")
    if total_high > 0:
        recommendations.append("🟠 HIGH PRIORITY: Remediate HIGH severity issues within 7 days")
    if total_medium > 0:
        recommendations.append("🟡 MEDIUM PRIORITY: Plan remediation for MEDIUM issues within 30 days")
    if total_low > 0:
        recommendations.append("🔵 LOW PRIORITY: Address LOW severity issues in next maintenance window")
    if not recommendations:
        recommendations.append("✅ Excellent! No security issues found")
    
    # Build analysis result
    analysis = {
        "analysis_timestamp": datetime.utcnow().isoformat() + "Z",
        "security_score": score,
        "risk_level": risk_level,
        "compliance_status": compliance_status,
        "total_findings": total_findings,
        "findings_by_severity": {
            "critical": total_critical,
            "high": total_high,
            "medium": total_medium,
            "low": total_low
        },
        "findings_by_service": {
            "s3": {
                "critical": s3_critical,
                "high": s3_high,
                "medium": s3_medium,
                "low": s3_low,
                "total": s3_critical + s3_high + s3_medium + s3_low
            },
            "iam": {
                "critical": iam_critical,
                "high": iam_high,
                "medium": iam_medium,
                "low": iam_low,
                "total": iam_critical + iam_high + iam_medium + iam_low
            }
        },
        "recommendations": recommendations,
        "executive_summary": f"Security audit completed. Overall score: {score}/100 ({risk_level} risk). "
                           f"Found {total_findings} issues: {total_critical} critical, {total_high} high, "
                           f"{total_medium} medium, {total_low} low. Status: {compliance_status}."
    }
    
    return json.dumps(analysis, indent=2)


if __name__ == "__main__":
    # Test with sample data
    print("Testing Analyzer Tool...")
    print("=" * 60)
    
    # Sample S3 findings
    s3_sample = json.dumps({
        "service": "S3",
        "findings": """
Bucket: public-bucket
Issues: Public access enabled, No encryption
Severity: CRITICAL

Bucket: logs-bucket
Issues: Versioning disabled
Severity: HIGH
        """
    })
    
    # Sample IAM findings
    iam_sample = json.dumps({
        "service": "IAM",
        "findings": """
Resource: root-account
Issues: MFA not enabled
Severity: CRITICAL

Resource: old-user
Issues: Access key older than 90 days
Severity: HIGH
        """
    })
    
    result = analyze_findings(s3_sample, iam_sample)
    print(result)
