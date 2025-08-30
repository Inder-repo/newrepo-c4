import streamlit as st
import pandas as pd
import plotly.graph_objects as go
from plotly.subplots import make_subplots
import plotly.express as px
import json
from typing import Dict, List, Any
import uuid
from datetime import datetime, date

# Configure Streamlit page
st.set_page_config(
    page_title="Security Architecture C4 STRIDE Tool",
    page_icon="🔒",
    layout="wide",
    initial_sidebar_state="expanded"
)

# Initialize session state
def init_session_state():
    if 'current_view' not in st.session_state:
        st.session_state.current_view = "Business"
    if 'selected_business_capability' not in st.session_state:
        st.session_state.selected_business_capability = None
    if 'selected_system' not in st.session_state:
        st.session_state.selected_system = None
    if 'selected_container' not in st.session_state:
        st.session_state.selected_container = None
    
    # Architecture elements
    if 'business_capabilities' not in st.session_state:
        st.session_state.business_capabilities = []
    if 'systems' not in st.session_state:
        st.session_state.systems = []
    if 'containers' not in st.session_state:
        st.session_state.containers = []
    if 'data_flows' not in st.session_state:
        st.session_state.data_flows = []
    
    # Security elements
    if 'security_projects' not in st.session_state:
        st.session_state.security_projects = []
    if 'threat_models' not in st.session_state:
        st.session_state.threat_models = []
    if 'security_controls' not in st.session_state:
        st.session_state.security_controls = []
    if 'control_mappings' not in st.session_state:
        st.session_state.control_mappings = []

# STRIDE threat categories
STRIDE_CATEGORIES = {
    "Spoofing": "Impersonating something or someone else",
    "Tampering": "Modifying data or code",
    "Repudiation": "Claiming to have not performed an action",
    "Information Disclosure": "Exposing information to unauthorized individuals",
    "Denial of Service": "Deny or degrade service to users",
    "Elevation of Privilege": "Gain capabilities without proper authorization"
}

# Security control frameworks
CONTROL_FRAMEWORKS = {
    "NIST CSF": ["Identify", "Protect", "Detect", "Respond", "Recover"],
    "ISO 27001": ["A.5 Information Security Policies", "A.6 Organization of Information Security", 
                  "A.7 Human Resource Security", "A.8 Asset Management", "A.9 Access Control",
                  "A.10 Cryptography", "A.11 Physical and Environmental Security", 
                  "A.12 Operations Security", "A.13 Communications Security"],
    "OWASP": ["Authentication", "Authorization", "Input Validation", "Output Encoding",
              "Cryptography", "Error Handling", "Logging", "Data Protection"],
    "Custom": []
}

CONTROL_TYPES = ["Preventive", "Detective", "Corrective", "Deterrent", "Recovery", "Compensating"]
TRUST_LEVELS = ["Public", "Internal", "Restricted", "Confidential"]
THREAT_SEVERITY = ["Critical", "High", "Medium", "Low"]

def navigation_breadcrumb():
    """Display navigation breadcrumb and layer switcher"""
    st.markdown("### 🧭 Architecture Navigation")
    
    # Breadcrumb trail
    breadcrumb_parts = []
    if st.session_state.current_view == "Business":
        breadcrumb_parts = ["🏢 Business View"]
    elif st.session_state.current_view == "System":
        business_name = "All Capabilities"
        if st.session_state.selected_business_capability:
            capability = next((c for c in st.session_state.business_capabilities 
                             if c["id"] == st.session_state.selected_business_capability), None)
            if capability:
                business_name = capability["name"]
        breadcrumb_parts = ["🏢 Business View", f"🏗️ System View ({business_name})"]
    elif st.session_state.current_view == "Container":
        business_name = "All Capabilities"
        system_name = "All Systems"
        if st.session_state.selected_business_capability:
            capability = next((c for c in st.session_state.business_capabilities 
                             if c["id"] == st.session_state.selected_business_capability), None)
            if capability:
                business_name = capability["name"]
        if st.session_state.selected_system:
            system = next((s for s in st.session_state.systems 
                          if s["id"] == st.session_state.selected_system), None)
            if system:
                system_name = system["name"]
        breadcrumb_parts = ["🏢 Business View", f"🏗️ System View ({business_name})", f"📦 Container View ({system_name})"]
    
    st.markdown(" > ".join(breadcrumb_parts))
    
    # Layer navigation buttons
    col1, col2, col3, col4 = st.columns([2, 2, 2, 6])
    
    with col1:
        if st.button("🏢 Business", type="primary" if st.session_state.current_view == "Business" else "secondary"):
            st.session_state.current_view = "Business"
            st.rerun()
    
    with col2:
        if st.button("🏗️ System", type="primary" if st.session_state.current_view == "System" else "secondary"):
            st.session_state.current_view = "System"
            st.rerun()
    
    with col3:
        if st.button("📦 Container", type="primary" if st.session_state.current_view == "Container" else "secondary"):
            st.session_state.current_view = "Container"
            st.rerun()

def create_security_project():
    """Create and manage security projects"""
    st.subheader("📁 Security Projects")
    
    with st.expander("➕ Create New Security Project"):
        col1, col2 = st.columns(2)
        
        with col1:
            project_name = st.text_input("Project Name", key="new_project_name")
            project_owner = st.text_input("Project Owner", key="new_project_owner")
            start_date = st.date_input("Start Date", key="new_project_start")
        
        with col2:
            project_description = st.text_area("Description", key="new_project_description")
            project_status = st.selectbox("Status", ["Planning", "In Progress", "Review", "Completed"], key="new_project_status")
            end_date = st.date_input("Target End Date", key="new_project_end")
        
        if st.button("Create Project", key="create_project_btn"):
            if project_name:
                new_project = {
                    "id": str(uuid.uuid4()),
                    "name": project_name,
                    "description": project_description,
                    "owner": project_owner,
                    "status": project_status,
                    "start_date": start_date.isoformat(),
                    "end_date": end_date.isoformat(),
                    "created_at": datetime.now().isoformat()
                }
                st.session_state.security_projects.append(new_project)
                st.success(f"Created project: {project_name}")
                st.rerun()
    
    # Display existing projects
    if st.session_state.security_projects:
        st.subheader("📋 Existing Projects")
        
        projects_df = pd.DataFrame([{
            "Project": p["name"],
            "Owner": p["owner"],
            "Status": p["status"],
            "Start Date": p["start_date"],
            "End Date": p["end_date"]
        } for p in st.session_state.security_projects])
        
        st.dataframe(projects_df, use_container_width=True)

def create_threat_model():
    """Create STRIDE threat models"""
    st.subheader("⚠️ STRIDE Threat Modeling")
    
    # Select target element based on current view
    target_elements = []
    if st.session_state.current_view == "Business":
        target_elements = [(bc["id"], bc["name"], "Business Capability") for bc in st.session_state.business_capabilities]
    elif st.session_state.current_view == "System":
        target_elements = [(s["id"], s["name"], "System") for s in st.session_state.systems]
    elif st.session_state.current_view == "Container":
        target_elements = [(c["id"], c["name"], "Container") for c in st.session_state.containers]
    
    if not target_elements:
        st.warning(f"No {st.session_state.current_view.lower()} elements available for threat modeling.")
        return
    
    with st.expander("➕ Create New Threat Model"):
        col1, col2 = st.columns(2)
        
        with col1:
            target_element = st.selectbox(
                "Target Element",
                target_elements,
                format_func=lambda x: f"{x[1]} ({x[2]})",
                key="threat_target"
            )
            
            stride_category = st.selectbox("STRIDE Category", list(STRIDE_CATEGORIES.keys()), key="threat_stride")
            st.info(f"**{stride_category}:** {STRIDE_CATEGORIES[stride_category]}")
            
            threat_description = st.text_area("Threat Description", key="threat_description")
        
        with col2:
            threat_severity = st.selectbox("Severity", THREAT_SEVERITY, key="threat_severity")
            likelihood = st.selectbox("Likelihood", ["Very High", "High", "Medium", "Low", "Very Low"], key="threat_likelihood")
            
            attack_vector = st.text_input("Attack Vector", key="threat_vector")
            impact_description = st.text_area("Impact Description", key="threat_impact")
        
        if st.button("Add Threat", key="add_threat_btn"):
            if target_element and threat_description:
                new_threat = {
                    "id": str(uuid.uuid4()),
                    "target_element_id": target_element[0],
                    "target_element_name": target_element[1],
                    "target_element_type": target_element[2],
                    "stride_category": stride_category,
                    "description": threat_description,
                    "severity": threat_severity,
                    "likelihood": likelihood,
                    "attack_vector": attack_vector,
                    "impact": impact_description,
                    "view_layer": st.session_state.current_view,
                    "created_at": datetime.now().isoformat()
                }
                st.session_state.threat_models.append(new_threat)
                st.success(f"Added {stride_category} threat to {target_element[1]}")
                st.rerun()

def create_security_control():
    """Create security controls mapped to projects"""
    st.subheader("🛡️ Security Controls")
    
    if not st.session_state.security_projects:
        st.warning("Please create security projects first to map controls.")
        return
    
    with st.expander("➕ Add Security Control"):
        col1, col2 = st.columns(2)
        
        with col1:
            control_name = st.text_input("Control Name", key="new_control_name")
            framework = st.selectbox("Framework", list(CONTROL_FRAMEWORKS.keys()), key="new_control_framework")
            
            if framework == "Custom":
                category = st.text_input("Custom Category", key="new_control_category")
            else:
                category = st.selectbox("Category", CONTROL_FRAMEWORKS[framework], key="new_control_category")
            
            control_type = st.selectbox("Control Type", CONTROL_TYPES, key="new_control_type")
        
        with col2:
            project = st.selectbox(
                "Associated Project",
                st.session_state.security_projects,
                format_func=lambda x: f"{x['name']} ({x['status']})",
                key="new_control_project"
            )
            
            description = st.text_area("Description", key="new_control_description")
            risk_level = st.selectbox("Risk Level", THREAT_SEVERITY, key="new_control_risk")
        
        # STRIDE threat mitigation
        st.markdown("**STRIDE Threat Mitigation:**")
        stride_mitigations = st.multiselect(
            "Mitigates STRIDE Categories",
            list(STRIDE_CATEGORIES.keys()),
            key="new_control_stride"
        )
        
        if st.button("Add Control", key="add_control_btn"):
            if control_name and category and project:
                new_control = {
                    "id": str(uuid.uuid4()),
                    "name": control_name,
                    "framework": framework,
                    "category": category,
                    "type": control_type,
                    "description": description,
                    "risk_level": risk_level,
                    "project_id": project["id"],
                    "project_name": project["name"],
                    "stride_mitigations": stride_mitigations,
                    "created_at": datetime.now().isoformat()
                }
                st.session_state.security_controls.append(new_control)
                st.success(f"Added security control: {control_name}")
                st.rerun()

def draw_architecture():
    """Interactive architecture drawing interface"""
    st.subheader(f"✏️ Draw {st.session_state.current_view} Architecture")
    
    if st.session_state.current_view == "Business":
        draw_business_view()
    elif st.session_state.current_view == "System":
        draw_system_view()
    elif st.session_state.current_view == "Container":
        draw_container_view()

def draw_business_view():
    """Draw business capability view"""
    st.markdown("**Business Capabilities & External Actors**")
    
    col1, col2 = st.columns([2, 1])
    
    with col2:
        st.markdown("**Add Business Capability**")
        capability_name = st.text_input("Capability Name", key="bus_cap_name")
        capability_desc = st.text_area("Description", key="bus_cap_desc")
        capability_owner = st.text_input("Business Owner", key="bus_cap_owner")
        
        if st.button("Add Capability", key="add_bus_cap"):
            if capability_name:
                new_capability = {
                    "id": str(uuid.uuid4()),
                    "name": capability_name,
                    "description": capability_desc,
                    "owner": capability_owner,
                    "type": "Business Capability"
                }
                st.session_state.business_capabilities.append(new_capability)
                st.success(f"Added capability: {capability_name}")
                st.rerun()
        
        st.markdown("**Add External Actor**")
        actor_name = st.text_input("Actor Name", key="ext_actor_name")
        actor_type = st.selectbox("Actor Type", ["Person", "External System", "Organization"], key="ext_actor_type")
        
        if st.button("Add Actor", key="add_ext_actor"):
            if actor_name:
                new_actor = {
                    "id": str(uuid.uuid4()),
                    "name": actor_name,
                    "description": f"External {actor_type}",
                    "type": "External Actor",
                    "actor_type": actor_type
                }
                st.session_state.business_capabilities.append(new_actor)
                st.success(f"Added actor: {actor_name}")
                st.rerun()
    
    with col1:
        # Create business view diagram
        if st.session_state.business_capabilities:
            fig = go.Figure()
            
            capabilities = [bc for bc in st.session_state.business_capabilities if bc["type"] == "Business Capability"]
            actors = [bc for bc in st.session_state.business_capabilities if bc["type"] == "External Actor"]
            
            # Plot business capabilities (center)
            if capabilities:
                fig.add_trace(go.Scatter(
                    x=[i for i in range(len(capabilities))],
                    y=[0] * len(capabilities),
                    mode='markers+text',
                    marker=dict(size=60, color='lightblue', symbol='square'),
                    text=[cap["name"] for cap in capabilities],
                    textposition="middle center",
                    name="Business Capabilities",
                    customdata=[cap["id"] for cap in capabilities],
                    hovertemplate="<b>%{text}</b><br>Click to drill down<extra></extra>"
                ))
            
            # Plot external actors (around the edge)
            if actors:
                import math
                actor_positions = []
                for i, actor in enumerate(actors):
                    angle = 2 * math.pi * i / len(actors)
                    x = 2 * math.cos(angle)
                    y = 2 * math.sin(angle)
                    actor_positions.append((x, y))
                
                fig.add_trace(go.Scatter(
                    x=[pos[0] for pos in actor_positions],
                    y=[pos[1] for pos in actor_positions],
                    mode='markers+text',
                    marker=dict(size=40, color='lightcoral', symbol='circle'),
                    text=[actor["name"] for actor in actors],
                    textposition="middle center",
                    name="External Actors",
                    customdata=[actor["id"] for actor in actors]
                ))
            
            fig.update_layout(
                title="Business Context View",
                showlegend=True,
                height=400,
                xaxis=dict(showgrid=False, showticklabels=False, zeroline=False),
                yaxis=dict(showgrid=False, showticklabels=False, zeroline=False)
            )
            
            selected_points = st.plotly_chart(fig, use_container_width=True, on_select="rerun")
            
            # Handle capability selection for drill-down
            if selected_points and selected_points["selection"]["points"]:
                selected_point = selected_points["selection"]["points"][0]
                if "customdata" in selected_point:
                    selected_id = selected_point["customdata"]
                    selected_capability = next((c for c in capabilities if c["id"] == selected_id), None)
                    if selected_capability:
                        st.session_state.selected_business_capability = selected_id
                        st.session_state.current_view = "System"
                        st.rerun()

def draw_system_view():
    """Draw system view"""
    st.markdown(f"**Systems View**")
    
    # Show context info
    if st.session_state.selected_business_capability:
        capability = next((c for c in st.session_state.business_capabilities 
                         if c["id"] == st.session_state.selected_business_capability), None)
        if capability:
            st.info(f"📋 Context: {capability['name']} - {capability['description']}")
    
    col1, col2 = st.columns([2, 1])
    
    with col2:
        st.markdown("**Add System**")
        system_name = st.text_input("System Name", key="sys_name")
        system_desc = st.text_area("Description", key="sys_desc")
        system_tech = st.text_input("Technology Stack", key="sys_tech")
        system_trust = st.selectbox("Trust Level", TRUST_LEVELS, key="sys_trust")
        
        if st.button("Add System", key="add_sys"):
            if system_name:
                new_system = {
                    "id": str(uuid.uuid4()),
                    "name": system_name,
                    "description": system_desc,
                    "technology": system_tech,
                    "trust_level": system_trust,
                    "business_capability_id": st.session_state.selected_business_capability
                }
                st.session_state.systems.append(new_system)
                st.success(f"Added system: {system_name}")
                st.rerun()
    
    with col1:
        # Filter systems by selected business capability
        relevant_systems = st.session_state.systems
        if st.session_state.selected_business_capability:
            relevant_systems = [s for s in st.session_state.systems 
                              if s.get("business_capability_id") == st.session_state.selected_business_capability]
        
        if relevant_systems:
            fig = go.Figure()
            
            # Color mapping for trust levels
            trust_colors = {"Public": "red", "Internal": "orange", "Restricted": "yellow", "Confidential": "green"}
            
            fig.add_trace(go.Scatter(
                x=[i for i in range(len(relevant_systems))],
                y=[0] * len(relevant_systems),
                mode='markers+text',
                marker=dict(
                    size=80, 
                    color=[trust_colors[s["trust_level"]] for s in relevant_systems],
                    symbol='hexagon'
                ),
                text=[s["name"] for s in relevant_systems],
                textposition="middle center",
                name="Systems",
                customdata=[s["id"] for s in relevant_systems],
                hovertemplate="<b>%{text}</b><br>Trust: %{marker.color}<br>Click to drill down<extra></extra>"
            ))
            
            fig.update_layout(
                title="System Context View",
                showlegend=True,
                height=400,
                xaxis=dict(showgrid=False, showticklabels=False, zeroline=False),
                yaxis=dict(showgrid=False, showticklabels=False, zeroline=False)
            )
            
            selected_points = st.plotly_chart(fig, use_container_width=True, on_select="rerun")
            
            # Handle system selection for drill-down
            if selected_points and selected_points["selection"]["points"]:
                selected_point = selected_points["selection"]["points"][0]
                if "customdata" in selected_point:
                    selected_id = selected_point["customdata"]
                    st.session_state.selected_system = selected_id
                    st.session_state.current_view = "Container"
                    st.rerun()

def draw_container_view():
    """Draw container view"""
    st.markdown("**Container View**")
    
    # Show context info
    if st.session_state.selected_system:
        system = next((s for s in st.session_state.systems 
                      if s["id"] == st.session_state.selected_system), None)
        if system:
            st.info(f"🏗️ System Context: {system['name']} - {system['description']}")
    
    col1, col2 = st.columns([2, 1])
    
    with col2:
        st.markdown("**Add Container**")
        container_name = st.text_input("Container Name", key="cont_name")
        container_desc = st.text_area("Description", key="cont_desc")
        container_tech = st.text_input("Technology", key="cont_tech")
        container_trust = st.selectbox("Trust Level", TRUST_LEVELS, key="cont_trust")
        container_type = st.selectbox("Container Type", 
                                    ["Web Application", "API", "Database", "Message Queue", "Service", "Lambda"], 
                                    key="cont_type")
        
        if st.button("Add Container", key="add_cont"):
            if container_name:
                new_container = {
                    "id": str(uuid.uuid4()),
                    "name": container_name,
                    "description": container_desc,
                    "technology": container_tech,
                    "trust_level": container_trust,
                    "container_type": container_type,
                    "system_id": st.session_state.selected_system
                }
                st.session_state.containers.append(new_container)
                st.success(f"Added container: {container_name}")
                st.rerun()
        
        # Add data flow
        st.markdown("**Add Data Flow**")
        relevant_containers = [c for c in st.session_state.containers 
                             if c.get("system_id") == st.session_state.selected_system]
        
        if len(relevant_containers) >= 2:
            source_container = st.selectbox("Source", relevant_containers, 
                                          format_func=lambda x: x["name"], key="flow_source")
            target_container = st.selectbox("Target", relevant_containers, 
                                          format_func=lambda x: x["name"], key="flow_target")
            flow_protocol = st.text_input("Protocol/Interface", key="flow_protocol")
            flow_data = st.text_input("Data Description", key="flow_data")
            
            if st.button("Add Data Flow", key="add_flow"):
                if source_container and target_container and source_container != target_container:
                    new_flow = {
                        "id": str(uuid.uuid4()),
                        "source_id": source_container["id"],
                        "source_name": source_container["name"],
                        "target_id": target_container["id"],
                        "target_name": target_container["name"],
                        "protocol": flow_protocol,
                        "data": flow_data,
                        "system_id": st.session_state.selected_system
                    }
                    st.session_state.data_flows.append(new_flow)
                    st.success(f"Added data flow: {source_container['name']} → {target_container['name']}")
                    st.rerun()
    
    with col1:
        # Filter containers by selected system
        relevant_containers = [c for c in st.session_state.containers 
                             if c.get("system_id") == st.session_state.selected_system]
        relevant_flows = [f for f in st.session_state.data_flows 
                         if f.get("system_id") == st.session_state.selected_system]
        
        if relevant_containers:
            fig = go.Figure()
            
            # Container type symbols
            container_symbols = {
                "Web Application": "square",
                "API": "hexagon",
                "Database": "circle",
                "Message Queue": "diamond",
                "Service": "hexagon",
                "Lambda": "triangle-up"
            }
            
            trust_colors = {"Public": "red", "Internal": "orange", "Restricted": "yellow", "Confidential": "green"}
            
            # Position containers in a grid
            import math
            grid_size = math.ceil(math.sqrt(len(relevant_containers)))
            positions = []
            for i, container in enumerate(relevant_containers):
                x = i % grid_size
                y = i // grid_size
                positions.append((x, y))
            
            fig.add_trace(go.Scatter(
                x=[pos[0] for pos in positions],
                y=[pos[1] for pos in positions],
                mode='markers+text',
                marker=dict(
                    size=60,
                    color=[trust_colors[c["trust_level"]] for c in relevant_containers],
                    symbol=[container_symbols.get(c["container_type"], "square") for c in relevant_containers]
                ),
                text=[c["name"] for c in relevant_containers],
                textposition="middle center",
                name="Containers",
                customdata=[c["id"] for c in relevant_containers]
            ))
            
            # Add data flows as arrows
            for flow in relevant_flows:
                source_idx = next((i for i, c in enumerate(relevant_containers) if c["id"] == flow["source_id"]), None)
                target_idx = next((i for i, c in enumerate(relevant_containers) if c["id"] == flow["target_id"]), None)
                
                if source_idx is not None and target_idx is not None:
                    source_pos = positions[source_idx]
                    target_pos = positions[target_idx]
                    
                    fig.add_annotation(
                        x=target_pos[0], y=target_pos[1],
                        ax=source_pos[0], ay=source_pos[1],
                        xref="x", yref="y",
                        axref="x", ayref="y",
                        arrowhead=2,
                        arrowsize=1,
                        arrowwidth=2,
                        arrowcolor="blue",
                        text=flow["protocol"],
                        textangle=0
                    )
            
            fig.update_layout(
                title="Container View",
                showlegend=True,
                height=500,
                xaxis=dict(showgrid=True, gridcolor="lightgray"),
                yaxis=dict(showgrid=True, gridcolor="lightgray")
            )
            
            st.plotly_chart(fig, use_container_width=True)

def draw_system_view():
    """Draw system view with threat model overlay"""
    st.markdown("**System Architecture View**")
    
    col1, col2 = st.columns([2, 1])
    
    with col2:
        st.markdown("**Add System**")
        system_name = st.text_input("System Name", key="sys_view_name")
        system_desc = st.text_area("Description", key="sys_view_desc")
        system_tech = st.text_input("Technology", key="sys_view_tech")
        system_trust = st.selectbox("Trust Level", TRUST_LEVELS, key="sys_view_trust")
        
        if st.button("Add System", key="add_sys_view"):
            if system_name:
                new_system = {
                    "id": str(uuid.uuid4()),
                    "name": system_name,
                    "description": system_desc,
                    "technology": system_tech,
                    "trust_level": system_trust,
                    "business_capability_id": st.session_state.selected_business_capability
                }
                st.session_state.systems.append(new_system)
                st.success(f"Added system: {system_name}")
                st.rerun()
    
    with col1:
        relevant_systems = st.session_state.systems
        if st.session_state.selected_business_capability:
            relevant_systems = [s for s in st.session_state.systems 
                              if s.get("business_capability_id") == st.session_state.selected_business_capability]
        
        if relevant_systems:
            # Create system diagram with threat overlay
            fig = go.Figure()
            
            trust_colors = {"Public": "red", "Internal": "orange", "Restricted": "yellow", "Confidential": "green"}
            
            # Get threat counts for each system
            system_threats = {}
            for threat in st.session_state.threat_models:
                if threat["target_element_type"] == "System" and threat["view_layer"] == "System":
                    system_id = threat["target_element_id"]
                    if system_id not in system_threats:
                        system_threats[system_id] = {"total": 0, "critical": 0, "high": 0}
                    system_threats[system_id]["total"] += 1
                    if threat["severity"] == "Critical":
                        system_threats[system_id]["critical"] += 1
                    elif threat["severity"] == "High":
                        system_threats[system_id]["high"] += 1
            
            # Plot systems with threat indicators
            for i, system in enumerate(relevant_systems):
                threat_info = system_threats.get(system["id"], {"total": 0, "critical": 0, "high": 0})
                
                # Base marker size based on threat count
                marker_size = 60 + (threat_info["total"] * 10)
                
                # Border color based on highest severity threat
                border_color = "green"
                if threat_info["critical"] > 0:
                    border_color = "darkred"
                elif threat_info["high"] > 0:
                    border_color = "red"
                
                fig.add_trace(go.Scatter(
                    x=[i],
                    y=[0],
                    mode='markers+text',
                    marker=dict(
                        size=marker_size,
                        color=trust_colors[system["trust_level"]],
                        symbol='hexagon',
                        line=dict(width=4, color=border_color)
                    ),
                    text=f"{system['name']}<br>({threat_info['total']} threats)",
                    textposition="middle center",
                    name=f"System: {system['name']}",
                    customdata=[system["id"]],
                    hovertemplate=f"<b>{system['name']}</b><br>Technology: {system['technology']}<br>Trust: {system['trust_level']}<br>Threats: {threat_info['total']}<extra></extra>"
                ))
            
            fig.update_layout(
                title="System View with Threat Indicators",
                showlegend=True,
                height=400,
                xaxis=dict(showgrid=False, showticklabels=False, zeroline=False),
                yaxis=dict(showgrid=False, showticklabels=False, zeroline=False)
            )
            
            selected_points = st.plotly_chart(fig, use_container_width=True, on_select="rerun")
            
            # Handle system selection for drill-down
            if selected_points and selected_points["selection"]["points"]:
                selected_point = selected_points["selection"]["points"][0]
                if "customdata" in selected_point:
                    selected_id = selected_point["customdata"]
                    st.session_state.selected_system = selected_id
                    st.session_state.current_view = "Container"
                    st.rerun()

def draw_container_view():
    """Draw container view with detailed threat modeling"""
    st.markdown("**Container Architecture View**")
    
    # Show context info
    if st.session_state.selected_system:
        system = next((s for s in st.session_state.systems 
                      if s["id"] == st.session_state.selected_system), None)
        if system:
            st.info(f"🏗️ System Context: {system['name']} - {system['description']}")
    
    col1, col2 = st.columns([2, 1])
    
    with col2:
        st.markdown("**Add Container**")
        container_name = st.text_input("Container Name", key="cont_view_name")
        container_desc = st.text_area("Description", key="cont_view_desc")
        container_tech = st.text_input("Technology", key="cont_view_tech")
        container_trust = st.selectbox("Trust Level", TRUST_LEVELS, key="cont_view_trust")
        container_type = st.selectbox("Container Type", 
                                    ["Web Application", "API", "Database", "Message Queue", "Service", "Lambda"], 
                                    key="cont_view_type")
        
        if st.button("Add Container", key="add_cont_view"):
            if container_name:
                new_container = {
                    "id": str(uuid.uuid4()),
                    "name": container_name,
                    "description": container_desc,
                    "technology": container_tech,
                    "trust_level": container_trust,
                    "container_type": container_type,
                    "system_id": st.session_state.selected_system
                }
                st.session_state.containers.append(new_container)
                st.success(f"Added container: {container_name}")
                st.rerun()
        
        # Add data flow
        st.markdown("**Add Data Flow**")
        relevant_containers = [c for c in st.session_state.containers 
                             if c.get("system_id") == st.session_state.selected_system]
        
        if len(relevant_containers) >= 2:
            source_container = st.selectbox("Source Container", relevant_containers, 
                                          format_func=lambda x: x["name"], key="flow_view_source")
            target_container = st.selectbox("Target Container", relevant_containers, 
                                          format_func=lambda x: x["name"], key="flow_view_target")
            flow_protocol = st.text_input("Protocol/Interface", key="flow_view_protocol")
            flow_data = st.text_input("Data Type", key="flow_view_data")
            flow_encryption = st.checkbox("Encrypted", key="flow_encryption")
            
            if st.button("Add Data Flow", key="add_flow_view"):
                if source_container and target_container and source_container != target_container:
                    new_flow = {
                        "id": str(uuid.uuid4()),
                        "source_id": source_container["id"],
                        "source_name": source_container["name"],
                        "target_id": target_container["id"],
                        "target_name": target_container["name"],
                        "protocol": flow_protocol,
                        "data": flow_data,
                        "encrypted": flow_encryption,
                        "system_id": st.session_state.selected_system
                    }
                    st.session_state.data_flows.append(new_flow)
                    st.success(f"Added data flow: {source_container['name']} → {target_container['name']}")
                    st.rerun()
    
    with col1:
        # Filter containers and flows by selected system
        relevant_containers = [c for c in st.session_state.containers 
                             if c.get("system_id") == st.session_state.selected_system]
        relevant_flows = [f for f in st.session_state.data_flows 
                         if f.get("system_id") == st.session_state.selected_system]
        
        if relevant_containers:
            fig = go.Figure()
            
            # Container type symbols and colors
            container_symbols = {
                "Web Application": "square",
                "API": "hexagon",
                "Database": "circle",
                "Message Queue": "diamond",
                "Service": "hexagon",
                "Lambda": "triangle-up"
            }
            
            trust_colors = {"Public": "red", "Internal": "orange", "Restricted": "yellow", "Confidential": "green"}
            
            # Get threat and control counts for each container
            container_threats = {}
            container_controls = {}
            
            for threat in st.session_state.threat_models:
                if threat["target_element_type"] == "Container" and threat["view_layer"] == "Container":
                    container_id = threat["target_element_id"]
                    if container_id not in container_threats:
                        container_threats[container_id] = 0
                    container_threats[container_id] += 1
            
            for mapping in st.session_state.control_mappings:
                if mapping["element_layer"] == "Container":
                    container_id = mapping["element_id"]
                    if container_id not in container_controls:
                        container_controls[container_id] = 0
                    container_controls[container_id] += 1
            
            # Position containers in a circular layout
            import math
            n_containers = len(relevant_containers)
            for i, container in enumerate(relevant_containers):
                if n_containers == 1:
                    x, y = 0, 0
                else:
                    angle = 2 * math.pi * i / n_containers
                    radius = 2
                    x = radius * math.cos(angle)
                    y = radius * math.sin(angle)
                
                threat_count = container_threats.get(container["id"], 0)
                control_count = container_controls.get(container["id"], 0)
                
                # Size based on threat count, border width based on control count
                marker_size = 40 + (threat_count * 8)
                border_width = max(2, control_count * 2)
                
                fig.add_trace(go.Scatter(
                    x=[x],
                    y=[y],
                    mode='markers+text',
                    marker=dict(
                        size=marker_size,
                        color=trust_colors[container["trust_level"]],
                        symbol=container_symbols.get(container["container_type"], "square"),
                        line=dict(width=border_width, color="blue")
                    ),
                    text=f"{container['name']}<br>T:{threat_count} C:{control_count}",
                    textposition="middle center",
                    name=container["name"],
                    customdata=[container["id"]],
                    hovertemplate=f"<b>{container['name']}</b><br>Type: {container['container_type']}<br>Technology: {container['technology']}<br>Trust: {container['trust_level']}<br>Threats: {threat_count}<br>Controls: {control_count}<extra></extra>"
                ))
            
            # Add data flow arrows
            for flow in relevant_flows:
                source_container = next((c for c in relevant_containers if c["id"] == flow["source_id"]), None)
                target_container = next((c for c in relevant_containers if c["id"] == flow["target_id"]), None)
                
                if source_container and target_container:
                    source_idx = relevant_containers.index(source_container)
                    target_idx = relevant_containers.index(target_container)
                    
                    if n_containers == 1:
                        continue
                    
                    # Calculate positions
                    source_angle = 2 * math.pi * source_idx / n_containers
                    target_angle = 2 * math.pi * target_idx / n_containers
                    radius = 2
                    
                    source_x = radius * math.cos(source_angle)
                    source_y = radius * math.sin(source_angle)
                    target_x = radius * math.cos(target_angle)
                    target_y = radius * math.sin(target_angle)
                    
                    # Arrow color based on encryption
                    arrow_color = "green" if flow.get("encrypted", False) else "red"
                    
                    fig.add_annotation(
                        x=target_x, y=target_y,
                        ax=source_x, ay=source_y,
                        xref="x", yref="y",
                        axref="x", ayref="y",
                        arrowhead=2,
                        arrowsize=1,
                        arrowwidth=3,
                        arrowcolor=arrow_color,
                        text=f"{flow['protocol']}<br>{flow['data']}",
                        textangle=0,
                        bgcolor="white",
                        bordercolor=arrow_color
                    )
            
            fig.update_layout(
                title="Container View with Threat & Control Indicators",
                showlegend=False,
                height=500,
                xaxis=dict(showgrid=False, showticklabels=False, zeroline=False, range=[-4, 4]),
                yaxis=dict(showgrid=False, showticklabels=False, zeroline=False, range=[-4, 4])
            )
            
            st.plotly_chart(fig, use_container_width=True)
            
            # Legend
            st.markdown("""
            **Legend:**
            - **Marker Size**: Number of threats identified
            - **Border Thickness**: Number of security controls applied
            - **🟢 Green Arrows**: Encrypted data flows
            - **🔴 Red Arrows**: Unencrypted data flows
            - **T**: Threat count, **C**: Control count
            """)

def threat_modeling_interface():
    """Enhanced threat modeling interface with STRIDE"""
    st.subheader(f"⚠️ STRIDE Threat Modeling - {st.session_state.current_view} View")
    
    # Get elements for current view
    target_elements = []
    if st.session_state.current_view == "Business":
        target_elements = [(bc["id"], bc["name"], "Business Capability") for bc in st.session_state.business_capabilities if bc["type"] == "Business Capability"]
    elif st.session_state.current_view == "System":
        relevant_systems = st.session_state.systems
        if st.session_state.selected_business_capability:
            relevant_systems = [s for s in st.session_state.systems 
                              if s.get("business_capability_id") == st.session_state.selected_business_capability]
        target_elements = [(s["id"], s["name"], "System") for s in relevant_systems]
    elif st.session_state.current_view == "Container":
        relevant_containers = [c for c in st.session_state.containers 
                             if c.get("system_id") == st.session_state.selected_system]
        target_elements = [(c["id"], c["name"], "Container") for c in relevant_containers]
    
    if not target_elements:
        st.warning(f"No {st.session_state.current_view.lower()} elements available for threat modeling.")
        return
    
    # Threat modeling form
    with st.expander("➕ Add New Threat"):
        col1, col2 = st.columns(2)
        
        with col1:
            target_element = st.selectbox(
                "Target Element",
                target_elements,
                format_func=lambda x: f"{x[1]} ({x[2]})",
                key="threat_target_elem"
            )
            
            stride_category = st.selectbox("STRIDE Category", list(STRIDE_CATEGORIES.keys()), key="threat_stride_cat")
            st.info(f"**{stride_category}:** {STRIDE_CATEGORIES[stride_category]}")
            
            threat_title = st.text_input("Threat Title", key="threat_title")
            threat_description = st.text_area("Threat Description", key="threat_desc")
        
        with col2:
            threat_severity = st.selectbox("Severity", THREAT_SEVERITY, key="threat_sev")
            likelihood = st.selectbox("Likelihood", ["Very High", "High", "Medium", "Low", "Very Low"], key="threat_like")
            
            attack_vector = st.text_input("Attack Vector", key="threat_vector")
            prerequisites = st.text_area("Prerequisites", key="threat_prereq")
            impact_description = st.text_area("Impact Description", key="threat_impact_desc")
        
        if st.button("Add Threat", key="add_threat_model_btn"):
            if target_element and threat_title and threat_description:
                new_threat = {
                    "id": str(uuid.uuid4()),
                    "title": threat_title,
                    "target_element_id": target_element[0],
                    "target_element_name": target_element[1],
                    "target_element_type": target_element[2],
                    "stride_category": stride_category,
                    "description": threat_description,
                    "severity": threat_severity,
                    "likelihood": likelihood,
                    "attack_vector": attack_vector,
                    "prerequisites": prerequisites,
                    "impact": impact_description,
                    "view_layer": st.session_state.current_view,
                    "created_at": datetime.now().isoformat()
                }
                st.session_state.threat_models.append(new_threat)
                st.success(f"Added {stride_category} threat: {threat_title}")
                st.rerun()
    
    # Display existing threats for current view
    current_threats = [t for t in st.session_state.threat_models 
                      if t["view_layer"] == st.session_state.current_view]
    
    if current_threats:
        st.subheader(f"🎯 Identified Threats - {st.session_state.current_view} View")
        
        # STRIDE category filter
        stride_filter = st.multiselect("Filter by STRIDE Category", list(STRIDE_CATEGORIES.keys()), key="stride_filter")
        
        filtered_threats = current_threats
        if stride_filter:
            filtered_threats = [t for t in current_threats if t["stride_category"] in stride_filter]
        
        for threat in filtered_threats:
            severity_color = {"Critical": "🔴", "High": "🟠", "Medium": "🟡", "Low": "🟢"}
            
            with st.expander(f"{severity_color.get(threat['severity'], '⚪')} {threat['stride_category']}: {threat['title']} → {threat['target_element_name']}"):
                col1, col2 = st.columns(2)
                with col1:
                    st.write(f"**Target:** {threat['target_element_name']} ({threat['target_element_type']})")
                    st.write(f"**Severity:** {threat['severity']}")
                    st.write(f"**Likelihood:** {threat['likelihood']}")
                    st.write(f"**Attack Vector:** {threat['attack_vector']}")
                
                with col2:
                    st.write(f"**STRIDE Category:** {threat['stride_category']}")
                    st.write(f"**Prerequisites:** {threat['prerequisites']}")
                    st.write(f"**Impact:** {threat['impact']}")
                
                st.write(f"**Description:** {threat['description']}")
                
                # Show mitigating controls
                mitigating_controls = [c for c in st.session_state.security_controls 
                                     if threat['stride_category'] in c.get('stride_mitigations', [])]
                
                if mitigating_controls:
                    st.write("**Potential Mitigating Controls:**")
                    for control in mitigating_controls[:3]:  # Show top 3
                        st.write(f"• {control['name']} ({control['framework']})")

def map_controls_with_projects():
    """Enhanced control mapping with project association"""
    st.subheader("🔗 Map Security Controls to Architecture")
    
    if not st.session_state.security_controls:
        st.warning("Please add security controls first.")
        return
    
    if not st.session_state.security_projects:
        st.warning("Please create security projects first.")
        return
    
    # Get elements for current view
    target_elements = []
    if st.session_state.current_view == "Business":
        target_elements = [(bc["id"], bc["name"], "Business Capability") for bc in st.session_state.business_capabilities if bc["type"] == "Business Capability"]
    elif st.session_state.current_view == "System":
        relevant_systems = st.session_state.systems
        if st.session_state.selected_business_capability:
            relevant_systems = [s for s in st.session_state.systems 
                              if s.get("business_capability_id") == st.session_state.selected_business_capability]
        target_elements = [(s["id"], s["name"], "System") for s in relevant_systems]
    elif st.session_state.current_view == "Container":
        relevant_containers = [c for c in st.session_state.containers 
                             if c.get("system_id") == st.session_state.selected_system]
        target_elements = [(c["id"], c["name"], "Container") for c in relevant_containers]
    
    if not target_elements:
        st.warning(f"No {st.session_state.current_view.lower()} elements available for control mapping.")
        return
    
    with st.expander("➕ Create Control Mapping"):
        col1, col2 = st.columns(2)
        
        with col1:
            selected_control = st.selectbox(
                "Security Control",
                st.session_state.security_controls,
                format_func=lambda x: f"{x['name']} ({x['framework']})",
                key="map_control_elem"
            )
            
            selected_element = st.selectbox(
                "Target Element",
                target_elements,
                format_func=lambda x: f"{x[1]} ({x[2]})",
                key="map_element_target"
            )
            
            implementation_details = st.text_area("Implementation Details", key="map_impl_details")
        
        with col2:
            effectiveness = st.selectbox("Effectiveness", ["High", "Medium", "Low"], key="map_effect")
            implementation_status = st.selectbox("Status", ["Implemented", "Planned", "In Progress", "Not Implemented"], key="map_status")
            
            # Show related threats
            related_threats = []
            if selected_element and selected_control:
                element_threats = [t for t in st.session_state.threat_models 
                                 if t["target_element_id"] == selected_element[0]]
                control_mitigations = selected_control.get("stride_mitigations", [])
                related_threats = [t for t in element_threats if t["stride_category"] in control_mitigations]
            
            if related_threats:
                st.write("**Mitigates Threats:**")
                for threat in related_threats[:3]:
                    st.write(f"• {threat['title']}")
            
            mitigated_threats = st.multiselect(
                "Select Mitigated Threats",
                [t["id"] for t in related_threats],
                format_func=lambda x: next(t["title"] for t in related_threats if t["id"] == x),
                key="mitigated_threats"
            )
        
        if st.button("Create Mapping", key="create_control_mapping"):
            if selected_control and selected_element:
                new_mapping = {
                    "id": str(uuid.uuid4()),
                    "control_id": selected_control["id"],
                    "control_name": selected_control["name"],
                    "element_id": selected_element[0],
                    "element_name": selected_element[1],
                    "element_type": selected_element[2],
                    "element_layer": st.session_state.current_view,
                    "project_id": selected_control["project_id"],
                    "project_name": selected_control["project_name"],
                    "implementation_details": implementation_details,
                    "effectiveness": effectiveness,
                    "status": implementation_status,
                    "mitigated_threats": mitigated_threats,
                    "created_at": datetime.now().isoformat()
                }
                st.session_state.control_mappings.append(new_mapping)
                st.success(f"Mapped {selected_control['name']} to {selected_element[1]}")
                st.rerun()

def visualize_stride_analysis():
    """STRIDE threat analysis visualization"""
    st.subheader("📊 STRIDE Threat Analysis")
    
    if not st.session_state.threat_models:
        st.warning("No threats identified yet. Please use the threat modeling interface.")
        return
    
    # Filter threats by current view
    view_threats = [t for t in st.session_state.threat_models 
                   if t["view_layer"] == st.session_state.current_view]
    
    if not view_threats:
        st.info(f"No threats identified for {st.session_state.current_view} view yet.")
        return
    
    # Create STRIDE analysis charts
    fig = make_subplots(
        rows=2, cols=2,
        subplot_titles=("STRIDE Categories Distribution", "Threat Severity Analysis", 
                       "Threats by Element", "Risk Heat Map"),
        specs=[[{"type": "bar"}, {"type": "pie"}],
               [{"type": "bar"}, {"type": "heatmap"}]]
    )
    
    # Chart 1: STRIDE Categories
    stride_counts = {}
    for threat in view_threats:
        category = threat["stride_category"]
        stride_counts[category] = stride_counts.get(category, 0) + 1
    
    fig.add_trace(
        go.Bar(x=list(stride_counts.keys()), y=list(stride_counts.values()),
               name="STRIDE Categories", marker_color="lightcoral"),
        row=1, col=1
    )
    
    # Chart 2: Severity Distribution
    severity_counts = {}
    for threat in view_threats:
        severity = threat["severity"]
        severity_counts[severity] = severity_counts.get(severity, 0) + 1
    
    colors = ["#ff0000", "#ff6600", "#ffcc00", "#00ff00"]  # Critical, High, Medium, Low
    fig.add_trace(
        go.Pie(labels=list(severity_counts.keys()), values=list(severity_counts.values()),
               name="Severity", marker_colors=colors),
        row=1, col=2
    )
    
    # Chart 3: Threats by Element
    element_threats = {}
    for threat in view_threats:
        element = threat["target_element_name"]
        element_threats[element] = element_threats.get(element, 0) + 1
    
    fig.add_trace(
        go.Bar(x=list(element_threats.keys()), y=list(element_threats.values()),
               name="Threats by Element", marker_color="lightblue"),
        row=2, col=1
    )
    
    # Chart 4: Risk Heat Map (STRIDE vs Elements)
    if len(element_threats) > 0 and len(stride_counts) > 0:
        # Create matrix for heatmap
        elements = list(element_threats.keys())
        stride_cats = list(STRIDE_CATEGORIES.keys())
        
        matrix = [[0 for _ in elements] for _ in stride_cats]
        
        for threat in view_threats:
            try:
                stride_idx = stride_cats.index(threat["stride_category"])
                element_idx = elements.index(threat["target_element_name"])
                severity_weight = {"Critical": 4, "High": 3, "Medium": 2, "Low": 1}
                matrix[stride_idx][element_idx] += severity_weight.get(threat["severity"], 1)
            except ValueError:
                continue
        
        fig.add_trace(
            go.Heatmap(
                z=matrix,
                x=elements,
                y=stride_cats,
                colorscale="Reds",
                name="Risk Heat Map"
            ),
            row=2, col=2
        )
    
    fig.update_layout(height=800, showlegend=False, title_text=f"STRIDE Analysis - {st.session_state.current_view} View")
    st.plotly_chart(fig, use_container_width=True)

def project_dashboard():
    """Security project dashboard with control mappings"""
    st.subheader("📁 Security Project Dashboard")
    
    if not st.session_state.security_projects:
        st.info("No security projects created yet.")
        return
    
    # Project metrics
    col1, col2, col3, col4 = st.columns(4)
    
    total_projects = len(st.session_state.security_projects)
    completed_projects = len([p for p in st.session_state.security_projects if p["status"] == "Completed"])
    in_progress_projects = len([p for p in st.session_state.security_projects if p["status"] == "In Progress"])
    
    with col1:
        st.metric("Total Projects", total_projects)
    with col2:
        st.metric("Completed", completed_projects)
    with col3:
        st.metric("In Progress", in_progress_projects)
    with col4:
        completion_rate = (completed_projects / total_projects * 100) if total_projects > 0 else 0
        st.metric("Completion Rate", f"{completion_rate:.1f}%")
    
    # Project details with control mappings
    st.subheader("📋 Project Details")
    
    for project in st.session_state.security_projects:
        with st.expander(f"📁 {project['name']} ({project['status']})"):
            col1, col2 = st.columns(2)
            
            with col1:
                st.write(f"**Owner:** {project['owner']}")
                st.write(f"**Status:** {project['status']}")
                st.write(f"**Start Date:** {project['start_date']}")
                st.write(f"**End Date:** {project['end_date']}")
            
            with col2:
                st.write(f"**Description:** {project['description']}")
            
            # Show associated controls
            project_controls = [c for c in st.session_state.security_controls 
                              if c["project_id"] == project["id"]]
            
            if project_controls:
                st.write("**Associated Security Controls:**")
                controls_df = pd.DataFrame([{
                    "Control": c["name"],
                    "Framework": c["framework"],
                    "Type": c["type"],
                    "Risk Level": c["risk_level"]
                } for c in project_controls])
                st.dataframe(controls_df, use_container_width=True)
                
                # Show control mappings
                project_mappings = [m for m in st.session_state.control_mappings 
                                  if m["project_id"] == project["id"]]
                
                if project_mappings:
                    st.write("**Control Mappings:**")
                    mappings_df = pd.DataFrame([{
                        "Control": m["control_name"],
                        "Element": m["element_name"],
                        "Layer": m["element_layer"],
                        "Status": m["status"],
                        "Effectiveness": m["effectiveness"]
                    } for m in project_mappings])
                    st.dataframe(mappings_df, use_container_width=True)
            else:
                st.info("No security controls associated with this project yet.")

def comprehensive_analysis():
    """Comprehensive security analysis across all views"""
    st.subheader("📈 Comprehensive Security Analysis")
    
    # Cross-layer threat analysis
    tab1, tab2, tab3, tab4 = st.tabs(["🎯 Threat Coverage", "🛡️ Control Effectiveness", "📊 Project Progress", "🔍 Risk Assessment"])
    
    with tab1:
        # Threat coverage across layers
        st.markdown("**Threat Distribution Across Architecture Layers**")
        
        layer_threat_data = {}
        for threat in st.session_state.threat_models:
            layer = threat["view_layer"]
            stride = threat["stride_category"]
            
            if layer not in layer_threat_data:
                layer_threat_data[layer] = {}
            if stride not in layer_threat_data[layer]:
                layer_threat_data[layer][stride] = 0
            layer_threat_data[layer][stride] += 1
        
        if layer_threat_data:
            # Create stacked bar chart
            fig = go.Figure()
            
            for stride_cat in STRIDE_CATEGORIES.keys():
                values = [layer_threat_data.get(layer, {}).get(stride_cat, 0) 
                         for layer in ["Business", "System", "Container"]]
                fig.add_trace(go.Bar(
                    name=stride_cat,
                    x=["Business", "System", "Container"],
                    y=values
                ))
            
            fig.update_layout(
                title="STRIDE Threats by Architecture Layer",
                barmode='stack',
                height=400
            )
            st.plotly_chart(fig, use_container_width=True)
        
        # Threat-to-Control mapping analysis
        st.markdown("**Threat Mitigation Coverage**")
        
        total_threats = len(st.session_state.threat_models)
        mitigated_threats = len([m for m in st.session_state.control_mappings if m.get("mitigated_threats")])
        
        col1, col2, col3 = st.columns(3)
        with col1:
            st.metric("Total Threats", total_threats)
        with col2:
            st.metric("Mitigated Threats", mitigated_threats)
        with col3:
            coverage_rate = (mitigated_threats / total_threats * 100) if total_threats > 0 else 0
            st.metric("Mitigation Coverage", f"{coverage_rate:.1f}%")
    
    with tab2:
        # Control effectiveness analysis
        st.markdown("**Security Control Effectiveness Analysis**")
        
        if st.session_state.control_mappings:
            # Effectiveness by layer
            layer_effectiveness = {}
            for mapping in st.session_state.control_mappings:
                layer = mapping["element_layer"]
                effectiveness = mapping["effectiveness"]
                
                if layer not in layer_effectiveness:
                    layer_effectiveness[layer] = {"High": 0, "Medium": 0, "Low": 0}
                layer_effectiveness[layer][effectiveness] += 1
            
            # Create effectiveness chart
            fig = go.Figure()
            
            for effectiveness in ["High", "Medium", "Low"]:
                values = [layer_effectiveness.get(layer, {}).get(effectiveness, 0) 
                         for layer in ["Business", "System", "Container"]]
                color = {"High": "green", "Medium": "orange", "Low": "red"}[effectiveness]
                fig.add_trace(go.Bar(
                    name=effectiveness,
                    x=["Business", "System", "Container"],
                    y=values,
                    marker_color=color
                ))
            
            fig.update_layout(
                title="Control Effectiveness by Layer",
                barmode='stack',
                height=400
            )
            st.plotly_chart(fig, use_container_width=True)
            
            # Control framework distribution
            framework_counts = {}
            for control in st.session_state.security_controls:
                framework = control["framework"]
                framework_counts[framework] = framework_counts.get(framework, 0) + 1
            
            if framework_counts:
                fig_pie = go.Figure(data=[go.Pie(
                    labels=list(framework_counts.keys()),
                    values=list(framework_counts.values()),
                    title="Security Framework Distribution"
                )])
                st.plotly_chart(fig_pie, use_container_width=True)
    
    with tab3:
        # Project progress analysis
        st.markdown("**Security Project Progress**")
        
        if st.session_state.security_projects:
            # Project status distribution
            status_counts = {}
            for project in st.session_state.security_projects:
                status = project["status"]
                status_counts[status] = status_counts.get(status, 0) + 1
            
            fig = go.Figure(data=[go.Pie(
                labels=list(status_counts.keys()),
                values=list(status_counts.values()),
                title="Project Status Distribution"
            )])
            st.plotly_chart(fig, use_container_width=True)
            
            # Project timeline
            st.markdown("**Project Timeline**")
            
            project_timeline = []
            for project in st.session_state.security_projects:
                project_controls = [c for c in st.session_state.security_controls 
                                  if c["project_id"] == project["id"]]
                control_mappings = [m for m in st.session_state.control_mappings 
                                  if m["project_id"] == project["id"]]
                
                project_timeline.append({
                    "Project": project["name"],
                    "Owner": project["owner"],
                    "Status": project["status"],
                    "Controls": len(project_controls),
                    "Mappings": len(control_mappings),
                    "Start": project["start_date"],
                    "End": project["end_date"]
                })
            
            timeline_df = pd.DataFrame(project_timeline)
            st.dataframe(timeline_df, use_container_width=True)
    
    with tab4:
        # Risk assessment
        st.markdown("**Risk Assessment Summary**")
        
        # Calculate risk scores
        risk_elements = []
        
        all_elements = []
        all_elements.extend([(bc["id"], bc["name"], "Business") for bc in st.session_state.business_capabilities if bc["type"] == "Business Capability"])
        all_elements.extend([(s["id"], s["name"], "System") for s in st.session_state.systems])
        all_elements.extend([(c["id"], c["name"], "Container") for c in st.session_state.containers])
        
        for element_id, element_name, element_type in all_elements:
            # Count threats
            element_threats = [t for t in st.session_state.threat_models 
                             if t["target_element_id"] == element_id]
            
            # Count controls
            element_controls = [m for m in st.session_state.control_mappings 
                              if m["element_id"] == element_id]
            
            # Calculate risk score
            threat_score = 0
            for threat in element_threats:
                severity_weights = {"Critical": 4, "High": 3, "Medium": 2, "Low": 1}
                likelihood_weights = {"Very High": 5, "High": 4, "Medium": 3, "Low": 2, "Very Low": 1}
                threat_score += severity_weights.get(threat["severity"], 1) * likelihood_weights.get(threat["likelihood"], 1)
            
            # Control mitigation factor
            control_mitigation = 0
            for control in element_controls:
                effectiveness_weights = {"High": 3, "Medium": 2, "Low": 1}
                control_mitigation += effectiveness_weights.get(control["effectiveness"], 1)
            
            # Final risk score (higher is worse)
            final_risk = max(0, threat_score - control_mitigation)
            
            risk_elements.append({
                "Element": element_name,
                "Type": element_type,
                "Threats": len(element_threats),
                "Controls": len(element_controls),
                "Risk Score": final_risk,
                "Risk Level": "Critical" if final_risk > 15 else "High" if final_risk > 10 else "Medium" if final_risk > 5 else "Low"
            })
        
        if risk_elements:
            risk_df = pd.DataFrame(risk_elements)
            risk_df = risk_df.sort_values("Risk Score", ascending=False)
            
            # Color code by risk level
            def color_risk_level(val):
                colors = {
                    "Critical": "background-color: #721c24; color: white",
                    "High": "background-color: #f5c6cb",
                    "Medium": "background-color: #fff3cd",
                    "Low": "background-color: #d4edda"
                }
                return colors.get(val, "")
            
            styled_df = risk_df.style.applymap(color_risk_level, subset=["Risk Level"])
            st.dataframe(styled_df, use_container_width=True)

def main():
    """Main application with enhanced navigation"""
    init_session_state()
    
    st.title("🔒 Security Architecture C4 STRIDE Tool")
    st.markdown("*Hierarchical Security Architecture with STRIDE Threat Modeling*")
    
    # Navigation breadcrumb
    navigation_breadcrumb()
    
    st.markdown("---")
    
    # Main content tabs
    main_tab = st.tabs(["✏️ Architecture Design", "⚠️ Threat Modeling", "🛡️ Security Controls", "🔗 Control Mapping", "📊 Analysis", "📁 Projects"])
    
    with main_tab[0]:  # Architecture Design
        st.header("Architecture Design")
        draw_architecture()
        
        # Show existing elements for current view
        if st.session_state.current_view == "Business" and st.session_state.business_capabilities:
            st.subheader("📚 Business Capabilities")
            capabilities = [bc for bc in st.session_state.business_capabilities if bc["type"] == "Business Capability"]
            actors = [bc for bc in st.session_state.business_capabilities if bc["type"] == "External Actor"]
            
            if capabilities:
                st.write("**Business Capabilities:**")
                for cap in capabilities:
                    st.write(f"• {cap['name']} - {cap['description']}")
            
            if actors:
                st.write("**External Actors:**")
                for actor in actors:
                    st.write(f"• {actor['name']} ({actor['actor_type']})")
        
        elif st.session_state.current_view == "System":
            relevant_systems = st.session_state.systems
            if st.session_state.selected_business_capability:
                relevant_systems = [s for s in st.session_state.systems 
                                  if s.get("business_capability_id") == st.session_state.selected_business_capability]
            
            if relevant_systems:
                st.subheader("🏗️ Systems")
                for system in relevant_systems:
                    st.write(f"• **{system['name']}** ({system['technology']}) - Trust: {system['trust_level']}")
        
        elif st.session_state.current_view == "Container":
            relevant_containers = [c for c in st.session_state.containers 
                                 if c.get("system_id") == st.session_state.selected_system]
            relevant_flows = [f for f in st.session_state.data_flows 
                            if f.get("system_id") == st.session_state.selected_system]
            
            if relevant_containers:
                st.subheader("📦 Containers")
                for container in relevant_containers:
                    st.write(f"• **{container['name']}** ({container['container_type']}) - {container['technology']}")
            
            if relevant_flows:
                st.subheader("🔄 Data Flows")
                for flow in relevant_flows:
                    encryption_status = "🔒" if flow.get("encrypted", False) else "🔓"
                    st.write(f"• {flow['source_name']} → {flow['target_name']} ({flow['protocol']}) {encryption_status}")
    
    with main_tab[1]:  # Threat Modeling
        st.header("STRIDE Threat Modeling")
        threat_modeling_interface()
        
        # Quick STRIDE reference
        with st.expander("📖 STRIDE Reference"):
            for category, description in STRIDE_CATEGORIES.items():
                st.write(f"**{category}:** {description}")
    
    with main_tab[2]:  # Security Controls
        st.header("Security Controls Management")
        
        # Projects first
        create_security_project()
        
        st.markdown("---")
        
        # Then controls
        create_security_control()
        
        # Show existing controls
        if st.session_state.security_controls:
            st.subheader("🛡️ Existing Security Controls")
            
            for control in st.session_state.security_controls:
                with st.expander(f"🛡️ {control['name']} ({control['framework']}) - Project: {control['project_name']}"):
                    col1, col2 = st.columns(2)
                    with col1:
                        st.write(f"**Category:** {control['category']}")
                        st.write(f"**Type:** {control['type']}")
                        st.write(f"**Risk Level:** {control['risk_level']}")
                    with col2:
                        st.write(f"**Project:** {control['project_name']}")
                        if control['stride_mitigations']:
                            st.write(f"**Mitigates:** {', '.join(control['stride_mitigations'])}")
                    st.write(f"**Description:** {control['description']}")
    
    with main_tab[3]:  # Control Mapping
        st.header("Security Control Mapping")
        map_controls_with_projects()
        
        # Show existing mappings for current view
        current_mappings = [m for m in st.session_state.control_mappings 
                           if m["element_layer"] == st.session_state.current_view]
        
        if current_mappings:
            st.subheader(f"🔗 Current Mappings - {st.session_state.current_view} View")
            
            mappings_df = pd.DataFrame([{
                "Control": m["control_name"],
                "Element": m["element_name"],
                "Project": m["project_name"],
                "Status": m["status"],
                "Effectiveness": m["effectiveness"],
                "Mitigated Threats": len(m.get("mitigated_threats", []))
            } for m in current_mappings])
            
            # Style the dataframe
            def color_status(val):
                colors = {
                    "Implemented": "background-color: #d4edda",
                    "In Progress": "background-color: #fff3cd",
                    "Planned": "background-color: #e2e3e5",
                    "Not Implemented": "background-color: #f8d7da"
                }
                return colors.get(val, "")
            
            styled_df = mappings_df.style.applymap(color_status, subset=["Status"])
            st.dataframe(styled_df, use_container_width=True)
    
    with main_tab[4]:  # Analysis
        st.header("Security Analysis")
        
        analysis_view = st.selectbox("Analysis Type", 
                                   ["STRIDE Analysis", "Comprehensive Analysis"], 
                                   key="analysis_type")
        
        if analysis_view == "STRIDE Analysis":
            visualize_stride_analysis()
        else:
            comprehensive_analysis()
    
    with main_tab[5]:  # Projects
        st.header("Security Projects")
        project_dashboard()
    
    # Sidebar with navigation state and quick stats
    st.sidebar.title("🧭 Navigation State")
    st.sidebar.markdown(f"**Current View:** {st.session_state.current_view}")
    
    if st.session_state.selected_business_capability:
        capability = next((c for c in st.session_state.business_capabilities 
                         if c["id"] == st.session_state.selected_business_capability), None)
        if capability:
            st.sidebar.markdown(f"**Business Context:** {capability['name']}")
    
    if st.session_state.selected_system:
        system = next((s for s in st.session_state.systems 
                      if s["id"] == st.session_state.selected_system), None)
        if system:
            st.sidebar.markdown(f"**System Context:** {system['name']}")
    
    st.sidebar.markdown("---")
    st.sidebar.markdown("### 📊 Quick Stats")
    st.sidebar.metric("Business Capabilities", len([bc for bc in st.session_state.business_capabilities if bc["type"] == "Business Capability"]))
    st.sidebar.metric("External Actors", len([bc for bc in st.session_state.business_capabilities if bc["type"] == "External Actor"]))
    st.sidebar.metric("Systems", len(st.session_state.systems))
    st.sidebar.metric("Containers", len(st.session_state.containers))
    st.sidebar.metric("Data Flows", len(st.session_state.data_flows))
    st.sidebar.metric("Threats Identified", len(st.session_state.threat_models))
    st.sidebar.metric("Security Controls", len(st.session_state.security_controls))
    st.sidebar.metric("Control Mappings", len(st.session_state.control_mappings))
    st.sidebar.metric("Security Projects", len(st.session_state.security_projects))
    
    # Reset navigation button
    if st.sidebar.button("🏠 Reset to Business View"):
        st.session_state.current_view = "Business"
        st.session_state.selected_business_capability = None
        st.session_state.selected_system = None
        st.session_state.selected_container = None
        st.rerun()
    
    # Clear all data button
    if st.sidebar.button("🗑️ Clear All Data", type="secondary"):
        for key in ['business_capabilities', 'systems', 'containers', 'data_flows', 
                   'security_projects', 'threat_models', 'security_controls', 'control_mappings']:
            st.session_state[key] = []
        st.session_state.current_view = "Business"
        st.session_state.selected_business_capability = None
        st.session_state.selected_system = None
        st.session_state.selected_container = None
        st.rerun()
    
    # Export functionality
    st.sidebar.markdown("---")
    st.sidebar.markdown("### 📥 Export Data")
    
    if st.sidebar.button("Export Security Model"):
        export_data = {
            "business_capabilities": st.session_state.business_capabilities,
            "systems": st.session_state.systems,
            "containers": st.session_state.containers,
            "data_flows": st.session_state.data_flows,
            "security_projects": st.session_state.security_projects,
            "threat_models": st.session_state.threat_models,
            "security_controls": st.session_state.security_controls,
            "control_mappings": st.session_state.control_mappings,
            "export_timestamp": datetime.now().isoformat()
        }
        
        json_data = json.dumps(export_data, indent=2)
        st.sidebar.download_button(
            label="Download JSON",
            data=json_data,
            file_name=f"security_architecture_model_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json",
            mime="application/json"
        )
    
    # Footer
    st.markdown("---")
    st.markdown("*Security Architecture C4 STRIDE Tool - Navigate through Business > System > Container views*")

if __name__ == "__main__":
    main()
