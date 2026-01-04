# AWS SecOps Agent

An AI-powered security operations agent for AWS infrastructure auditing and compliance.

## Features

- IAM permissions analysis and auditing
- S3 bucket security assessment
- Automated security reporting
- Interactive Streamlit UI

## Setup

1. Install dependencies:
```bash
pip install -r requirements.txt
```

2. Configure AWS credentials and environment variables in `.env`

3. Run the application:
```bash
run.bat
```

## Structure

- `agents/` - Core agent logic and orchestration
- `tools/` - Security analysis tools
- `ui/` - Streamlit user interface