"""
AWS Security Audit - Streamlit UI (Fixed Version)
Interactive web interface for security audit orchestrator
"""

import streamlit as st
import os
import sys
import json
import re
import time
from datetime import datetime
from dotenv import load_dotenv

# Add parent directory to path for imports
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from agents.planner import create_execution_plan
from agents.orchestrator import security_orchestrator, validate_service_request

load_dotenv()
os.environ["BYPASS_TOOL_CONSENT"] = "true"

# Get supported services
SUPPORTED_SERVICES = os.getenv("SUPPORTED_SERVICES", "s3,iam").upper()

# Page configuration
st.set_page_config(
    page_title="AWS Security Audit",
    page_icon="🔒",
    layout="wide"
)

# Initialize session state
if "messages" not in st.session_state:
    st.session_state.messages = []
if "processing" not in st.session_state:
    st.session_state.processing = False

# Header
st.title("🔒 AWS Security Audit System")
st.markdown(f"**Powered by Strands Agents - Agents-as-Tools Pattern**")
st.info(f"📋 Supported Services: {SUPPORTED_SERVICES}")

# Sidebar
with st.sidebar:
    st.header("🎯 Quick Actions")
    
    btn1 = st.button("🔍 Run Full Security Audit", use_container_width=True, disabled=st.session_state.processing)
    btn2 = st.button("📊 Quick Security Check", use_container_width=True, disabled=st.session_state.processing)
    btn3 = st.button("🪣 Audit S3 Only", use_container_width=True, disabled=st.session_state.processing)
    btn4 = st.button("👤 Audit IAM Only", use_container_width=True, disabled=st.session_state.processing)
    
    st.divider()
    
    st.header("🎯 Custom Assessment Criteria")
    custom_criteria = st.text_area(
        "Specify your focus areas:",
        placeholder="e.g., HIPAA compliance, PHI data encryption, production environment security, PCI-DSS requirements",
        height=100,
        help="Enter specific security concerns, compliance requirements, or areas you want the audit to focus on"
    )
    
    st.divider()
    
    st.header("🔑 IAM Permissions Check")
    resource_type = st.radio("Resource Type:", ["Role", "User"], horizontal=True)
    resource_name = st.text_input("Resource Name:", placeholder="e.g., MyAppRole")
    btn5 = st.button("🔍 Assess Permissions", use_container_width=True, disabled=st.session_state.processing)
    
    st.divider()
    
    st.header("🪣 S3 Bucket Check")
    bucket_name = st.text_input("Bucket Name:", placeholder="e.g., my-bucket")
    btn6 = st.button("🔍 Assess Bucket Security", use_container_width=True, disabled=st.session_state.processing)
    
    st.divider()
    
    st.header("💡 Example Requests")
    st.markdown("""
    - "Perform a complete security audit"
    - "Check my S3 buckets"
    - "Audit IAM configurations"
    - "Assess permissions for role MyRole"
    - "Check permissions for user john"
    - "Assess bucket my-bucket"
    - "Check security for bucket data-lake"
    """)
    
    st.divider()
    
    if st.button("🧹 Clear Chat History", use_container_width=True):
        st.session_state.messages = []
        st.rerun()
    
    st.divider()
    st.caption(f"💬 Messages: {len(st.session_state.messages)}")

# Handle button clicks
prompt_to_process = None

if btn1:
    prompt_to_process = "Perform a complete AWS security audit of my account"
elif btn2:
    prompt_to_process = "Give me a quick security assessment of my AWS account"
elif btn3:
    prompt_to_process = "Audit my S3 buckets for security issues and provide detailed findings"
elif btn4:
    prompt_to_process = "Audit my IAM configurations for security issues and provide detailed findings"
elif btn5 and resource_name:
    prompt_to_process = f"Assess permissions for IAM {resource_type.lower()} named {resource_name}"
elif btn5 and not resource_name:
    st.sidebar.warning("Please enter a resource name")
elif btn6 and bucket_name:
    prompt_to_process = f"Assess security configuration for S3 bucket named {bucket_name}"
elif btn6 and not bucket_name:
    st.sidebar.warning("Please enter a bucket name")

# Main content area
st.subheader("💬 Security Audit Chat")

# Display existing messages (except the one being processed)
messages_to_show = st.session_state.messages[:-1] if st.session_state.processing else st.session_state.messages

for message in messages_to_show:
    with st.chat_message(message["role"]):
        st.markdown(message["content"])

# Show user message being processed
if st.session_state.processing and len(st.session_state.messages) > 0:
    last_msg = st.session_state.messages[-1]
    if last_msg["role"] == "user":
        with st.chat_message("user"):
            st.markdown(last_msg["content"])

# Process prompt from buttons or chat input
user_input = st.chat_input("Ask about AWS security...", disabled=st.session_state.processing)

if prompt_to_process or user_input:
    prompt = prompt_to_process if prompt_to_process else user_input
    
    # Validate service scope FIRST before any processing
    is_valid, error_msg = validate_service_request(prompt)
    
    if not is_valid:
        # Add user message and error response
        st.session_state.messages.append({"role": "user", "content": prompt})
        st.session_state.messages.append({"role": "assistant", "content": error_msg})
        st.rerun()
    
    # Add user message immediately and rerun to show it
    st.session_state.messages.append({"role": "user", "content": prompt})
    st.session_state.processing = True
    st.rerun()

# Process if we're in processing state
if st.session_state.processing and len(st.session_state.messages) > 0:
    last_msg = st.session_state.messages[-1]
    
    # Only process if last message is from user and hasn't been processed
    if last_msg["role"] == "user":
        prompt = last_msg["content"]
        
        # Validate service scope first
        is_valid, error_msg = validate_service_request(prompt)
        
        if not is_valid:
            # Show error message
            with st.chat_message("assistant"):
                st.error(error_msg)
                st.session_state.messages.append({"role": "assistant", "content": error_msg})
            st.session_state.processing = False
            st.rerun()
        
        # Process with orchestrator
        with st.chat_message("assistant"):
            message_placeholder = st.empty()
            
            try:
                # Step 1: Create execution plan with streaming
                # Add custom criteria to prompt if provided
                if custom_criteria and custom_criteria.strip():
                    enhanced_prompt = f"{prompt}\n\nCustom Assessment Criteria: {custom_criteria.strip()}"
                else:
                    enhanced_prompt = prompt
                
                plan = create_execution_plan(enhanced_prompt)
                
                # Stream the plan
                plan_header = "**🎯 Execution Plan:**\n\n"
                message_placeholder.markdown(plan_header)
                
                displayed_plan = plan_header
                for char in plan:
                    displayed_plan += char
                    message_placeholder.markdown(displayed_plan + "▌")
                    time.sleep(0.01)
                
                plan_text = displayed_plan + "\n\n---\n\n"
                message_placeholder.markdown(plan_text)
                time.sleep(0.5)
                
                # Step 2: Execute with orchestrator using the detailed plan
                with st.spinner("🔍 Running security audit..."):
                    response = security_orchestrator(plan)
                    full_response = str(response)
                
                # Enhance response with detailed formatting
                complete_response = plan_text + full_response
                
                # Display character by character for streaming effect
                displayed_text = plan_text
                for char in full_response:
                    displayed_text += char
                    message_placeholder.markdown(displayed_text + "▆")
                    time.sleep(0.005)  # Fast streaming
                
                message_placeholder.markdown(complete_response)
                
                st.session_state.messages.append({"role": "assistant", "content": complete_response})
            
            except Exception as e:
                error_msg = f"❌ Error: {str(e)}"
                message_placeholder.error(error_msg)
                st.session_state.messages.append({"role": "assistant", "content": error_msg})
        
        st.session_state.processing = False
        st.rerun()