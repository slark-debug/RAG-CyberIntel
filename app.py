
import json
from pathlib import Path
from datetime import datetime

import pandas as pd
import streamlit as st


# --------------------------------------------------
# 1. PROJECT CONFIGURATION
# --------------------------------------------------

BASE_DIR = Path(__file__).resolve().parent
OUTPUT_DIR = BASE_DIR / "outputs"

RISK_JSON = OUTPUT_DIR / "risk" / "risk_assessment.json"
RISK_CSV = OUTPUT_DIR / "risk" / "risk_assessment.csv"

VALIDATION_JSON = (
    OUTPUT_DIR / "validation" / "evidence_validation_report.json"
)

MITRE_JSON = OUTPUT_DIR / "mitre" / "mitre_attack_mapping.json"
MITRE_CSV = OUTPUT_DIR / "mitre" / "mitre_attack_mapping.csv"

REPORT_DIR = OUTPUT_DIR / "reports"


# --------------------------------------------------
# 2. STREAMLIT PAGE CONFIGURATION
# --------------------------------------------------

st.set_page_config(
    page_title="RAG-CyberIntel Dashboard",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded"
)


# --------------------------------------------------
# 3. HELPER FUNCTIONS
# --------------------------------------------------

def load_json(file_path):
    """Load a JSON file safely."""
    try:
        if file_path.exists():
            with open(file_path, "r", encoding="utf-8") as file:
                return json.load(file)
    except Exception as error:
        st.warning(f"Could not read {file_path.name}: {error}")

    return None


def load_csv(file_path):
    """Load a CSV file safely."""
    try:
        if file_path.exists():
            return pd.read_csv(file_path)
    except Exception as error:
        st.warning(f"Could not read {file_path.name}: {error}")

    return pd.DataFrame()


def find_output_files(patterns, excluded=None):
    """Find output files when their exact names are not known."""
    excluded = excluded or set()
    found = []

    for pattern in patterns:
        for file_path in OUTPUT_DIR.rglob(pattern):
            if file_path.is_file() and file_path not in excluded:
                found.append(file_path)

    return sorted(set(found))


def get_nested_value(data, possible_keys):
    """Find a value by key, including inside nested dictionaries."""
    if isinstance(data, dict):
        for key, value in data.items():
            if key.lower() in possible_keys:
                return value

        for value in data.values():
            result = get_nested_value(value, possible_keys)
            if result is not None:
                return result

    elif isinstance(data, list):
        for item in data:
            result = get_nested_value(item, possible_keys)
            if result is not None:
                return result

    return None


def display_json(data):
    """Display JSON data in an expandable section."""
    if data is not None:
        with st.expander("View complete JSON output"):
            st.json(data)
    else:
        st.info("No JSON output is available yet.")


def display_csv(file_path, title):
    """Display a CSV file as a table."""
    if file_path.exists():
        dataframe = load_csv(file_path)

        if not dataframe.empty:
            st.subheader(title)
            st.dataframe(dataframe, use_container_width=True)
        else:
            st.info(f"{title}: No records found.")
    else:
        st.info(f"{title}: Output file not found.")


def severity_color(severity):
    severity = str(severity).upper()

    if severity == "CRITICAL":
        return "🔴"
    if severity == "HIGH":
        return "🟠"
    if severity == "MEDIUM":
        return "🟡"
    if severity == "LOW":
        return "🟢"

    return "⚪"


def get_latest_reports():
    """Return generated Markdown threat reports."""
    if not REPORT_DIR.exists():
        return []

    return sorted(
        REPORT_DIR.glob("threat_report_*.md"),
        key=lambda path: path.stat().st_mtime,
        reverse=True
    )


# --------------------------------------------------
# 4. LOAD PROJECT OUTPUTS
# --------------------------------------------------

risk_data = load_json(RISK_JSON)
validation_data = load_json(VALIDATION_JSON)
mitre_data = load_json(MITRE_JSON)

risk_table = load_csv(RISK_CSV)
mitre_table = load_csv(MITRE_CSV)

latest_reports = get_latest_reports()

# Search for IOC output files if their exact names differ.
ioc_files = find_output_files(
    ["*ioc*.csv", "*ioc*.json", "*indicator*.csv", "*indicator*.json"],
    excluded={RISK_CSV, MITRE_CSV}
)

# --------------------------------------------------
# 5. SIDEBAR
# --------------------------------------------------

st.sidebar.title("🛡️ RAG-CyberIntel")

st.sidebar.caption(
    "Intelligent Cybersecurity Threat Intelligence Framework"
)

page = st.sidebar.radio(
    "Navigation",
    [
        "Dashboard Overview",
        "PDF Research Chatbot",
        "Threat Reports",
        "IOC Analysis",
        "MITRE ATT&CK",
        "Evidence Validation",
        "Risk Assessment",
        "Project Information"
    ]
)

st.sidebar.divider()

if st.sidebar.button("🔄 Refresh Dashboard", use_container_width=True):
    st.rerun()

st.sidebar.caption("Local output viewer | RAG-CyberIntel")


# --------------------------------------------------
# 6. DASHBOARD OVERVIEW
# --------------------------------------------------

if page == "Dashboard Overview":

    st.title("🛡️ Cybersecurity Threat Intelligence Dashboard")

    st.markdown(
        "### An Intelligent Cybersecurity Threat Intelligence "
        "Framework Using Retrieval-Augmented Generation "
        "(RAG-CyberIntel)"
    )

    st.caption(
        "Integrated view of threat reports, indicators, "
        "MITRE mappings, validation and risk assessment."
    )

    # Extract values without assuming a fixed JSON structure.
    risk_score = get_nested_value(
        risk_data,
        {"overall_risk_score", "overall_score", "risk_score", "score"}
    )

    risk_level = get_nested_value(
        risk_data,
        {"overall_risk_level", "overall_level", "risk_level", "severity"}
    )

    validation_status = get_nested_value(
        validation_data,
        {"overall_status", "status", "validation_status"}
    )

    technique_count = len(risk_table) if not risk_table.empty else 0

    # Metric cards
    col1, col2, col3, col4 = st.columns(4)

    col1.metric(
        "Risk Score",
        f"{risk_score}/100" if isinstance(risk_score, (int, float))
        else "Not available"
    )

    col2.metric(
        "Risk Level",
        str(risk_level).upper() if risk_level is not None
        else "Not available"
    )

    col3.metric(
        "MITRE Records",
        len(mitre_table) if not mitre_table.empty else "Not available"
    )

    col4.metric(
        "Threat Reports",
        len(latest_reports)
    )

    st.divider()

    left, right = st.columns(2)

    with left:
        st.subheader("Evidence Validation")

        if validation_status is not None:
            st.success(f"Validation status: {validation_status}")
        else:
            st.info("Validation output is not available.")

        coverage = get_nested_value(
            validation_data,
            {"citation_coverage", "coverage", "coverage_percentage"}
        )

        if coverage is not None:
            st.metric("Citation Coverage", f"{coverage}%")

    with right:
        st.subheader("Risk Summary")

        if risk_level is not None:
            st.markdown(
                f"### {severity_color(risk_level)} {str(risk_level).upper()}"
            )

        if risk_score is not None:
            st.write(f"Overall risk score: **{risk_score}/100**")

    st.divider()

    st.subheader("Recent Threat Reports")

    if latest_reports:
        for report in latest_reports[:5]:
            st.write(f"📄 {report.name}")
    else:
        st.info("No generated threat reports found.")

    st.subheader("Project Output Status")

    status_rows = [
        ["Risk Assessment", RISK_JSON.exists()],
        ["Evidence Validation", VALIDATION_JSON.exists()],
        ["MITRE Mapping", MITRE_JSON.exists()],
        ["Threat Reports", len(latest_reports) > 0]
    ]

    status_df = pd.DataFrame(
        status_rows,
        columns=["Module Output", "Available"]
    )

    status_df["Status"] = status_df["Available"].map(
        {True: "Available", False: "Not found"}
    )

    st.dataframe(
        status_df[["Module Output", "Status"]],
        use_container_width=True,
        hide_index=True
    )


# --------------------------------------------------
# 7. PDF RESEARCH CHATBOT
# --------------------------------------------------

elif page == "PDF Research Chatbot":

    import streamlit as st
    from generation.qa_chatbot import (
        initialize_chatbot,
        answer_question,
        LLM_MODEL,
        MAX_OUTPUT_TOKENS,
        TOP_K,
    )

    st.title("💬 Ask Questions from Your Research PDFs")
    st.caption(
        "RAG-powered chatbot | Local Qwen 2.5 3B | "
        "Answers grounded in your indexed research papers"
    )

    st.info(
        "Ask questions about concepts, methods, findings, limitations, "
        "cybersecurity threats, detection, mitigation, or comparisons "
        "covered in the uploaded PDFs. Answers include PDF and page citations."
    )

    @st.cache_resource(show_spinner="Loading ChromaDB and hybrid retrieval...")
    def load_chat_resources():
        return initialize_chatbot()

    try:
        collection, documents, bm25 = load_chat_resources()
        pdf_names = sorted({
            str(item.get("metadata", {}).get("filename", "Unknown PDF"))
            for item in documents
        })

        col_a, col_b, col_c = st.columns(3)
        col_a.metric("Indexed PDF files", len(pdf_names))
        col_b.metric("Evidence chunks", len(documents))
        col_c.metric("Evidence chunks / answer", TOP_K)

        with st.expander("PDFs currently indexed"):
            for name in pdf_names:
                st.write(f"📄 {name}")

        if "rag_chat_messages" not in st.session_state:
            st.session_state.rag_chat_messages = []

        if st.button("🧹 Clear conversation", key="clear_rag_chat"):
            st.session_state.rag_chat_messages = []
            st.rerun()

        for message in st.session_state.rag_chat_messages:
            with st.chat_message(message["role"]):
                st.markdown(message["content"])
                if message.get("sources"):
                    with st.expander("📚 View supporting PDF sources"):
                        for source in message["sources"]:
                            st.write(
                                f"**[{source['source_id']}]** "
                                f"{source['filename']} — Page {source['page']} "
                                f"(Chunk: {source['chunk_id']})"
                            )

        question = st.chat_input(
            "Ask a question from your research PDFs..."
        )

        if question:
            st.session_state.rag_chat_messages.append({
                "role": "user",
                "content": question
            })

            with st.chat_message("user"):
                st.markdown(question)

            # Supply only the last two exchanges to keep the context small.
            history = st.session_state.rag_chat_messages[:-1][-4:]

            with st.chat_message("assistant"):
                with st.spinner("Searching the PDFs and generating an answer..."):
                    try:
                        result = answer_question(
                            question,
                            collection,
                            documents,
                            bm25,
                            history=history,
                        )
                        st.markdown(result["answer"])

                        if result["sources"]:
                            with st.expander("📚 Supporting PDF sources"):
                                for source in result["sources"]:
                                    st.write(
                                        f"**[{source['source_id']}]** "
                                        f"{source['filename']} — Page {source['page']} "
                                        f"(Chunk: {source['chunk_id']})"
                                    )

                        st.caption(
                            f"Retrieved {result['retrieved_chunks']} evidence chunks | "
                            f"Maximum generated tokens: {MAX_OUTPUT_TOKENS} | "
                            f"Model: {LLM_MODEL}"
                        )

                        st.session_state.rag_chat_messages.append({
                            "role": "assistant",
                            "content": result["answer"],
                            "sources": result["sources"],
                        })

                    except Exception as error:
                        error_message = (
                            f"Unable to generate an answer: {error}. "
                            "Check that Ollama is running and qwen2.5:3b "
                            "is installed."
                        )
                        st.error(error_message)
                        st.session_state.rag_chat_messages.append({
                            "role": "assistant",
                            "content": error_message,
                            "sources": [],
                        })

    except Exception as error:
        st.error(f"Chatbot initialization failed: {error}")
        st.markdown(
            "Check that Module 3 has populated the ChromaDB collection "
            "`cyberintel_documents`, and that Ollama is running."
        )


# --------------------------------------------------
# 8. THREAT REPORTS
# --------------------------------------------------

elif page == "Threat Reports":

    st.title("📄 Threat Intelligence Reports")

    if not latest_reports:
        st.warning("No threat reports found in outputs/reports.")
    else:
        report_names = [report.name for report in latest_reports]

        selected_report = st.selectbox(
            "Select a threat report",
            report_names
        )

        report_path = REPORT_DIR / selected_report

        try:
            report_text = report_path.read_text(encoding="utf-8")

            st.caption(
                "Last modified: "
                + datetime.fromtimestamp(
                    report_path.stat().st_mtime
                ).strftime("%d-%m-%Y %H:%M:%S")
            )

            st.markdown(report_text)

            st.download_button(
                label="⬇️ Download Threat Report",
                data=report_text,
                file_name=selected_report,
                mime="text/markdown"
            )

        except Exception as error:
            st.error(f"Unable to open report: {error}")


# --------------------------------------------------
# 8. IOC ANALYSIS
# --------------------------------------------------

elif page == "IOC Analysis":

    st.title("🔍 Indicator of Compromise Analysis")

    if not ioc_files:
        st.info(
            "No IOC CSV or JSON file was found. "
            "Check the output location created by Module 6."
        )
    else:
        selected_ioc = st.selectbox(
            "Select IOC output file",
            ioc_files,
            format_func=lambda path: str(path.relative_to(BASE_DIR))
        )

        if selected_ioc.suffix.lower() == ".csv":
            ioc_df = load_csv(selected_ioc)

            if not ioc_df.empty:
                st.metric("Total IOC Records", len(ioc_df))
                st.dataframe(ioc_df, use_container_width=True)

                st.download_button(
                    "⬇️ Download IOC Data",
                    data=ioc_df.to_csv(index=False),
                    file_name=selected_ioc.name,
                    mime="text/csv"
                )
        else:
            ioc_data = load_json(selected_ioc)
            display_json(ioc_data)


# --------------------------------------------------
# 9. MITRE ATT&CK ANALYSIS
# --------------------------------------------------

elif page == "MITRE ATT&CK":

    st.title("🎯 MITRE ATT&CK Technique Mapping")

    if not mitre_data and mitre_table.empty:
        st.warning("MITRE ATT&CK output is not available.")
    else:
        if not mitre_table.empty:
            st.metric("Total Technique Records", len(mitre_table))

            st.dataframe(
                mitre_table,
                use_container_width=True
            )

            st.download_button(
                "⬇️ Download MITRE Mapping CSV",
                data=mitre_table.to_csv(index=False),
                file_name="mitre_attack_mapping.csv",
                mime="text/csv"
            )

        if mitre_data is not None:
            display_json(mitre_data)


# --------------------------------------------------
# 10. EVIDENCE VALIDATION
# --------------------------------------------------

elif page == "Evidence Validation":

    st.title("✅ Evidence and Citation Validation")

    if validation_data is None:
        st.warning("Evidence validation report was not found.")
    else:
        status = get_nested_value(
            validation_data,
            {"overall_status", "status", "validation_status"}
        )

        coverage = get_nested_value(
            validation_data,
            {"citation_coverage", "coverage", "coverage_percentage"}
        )

        warnings = get_nested_value(
            validation_data,
            {"warnings", "warning_messages"}
        )

        uncited = get_nested_value(
            validation_data,
            {"uncited_sentences", "uncited"}
        )

        col1, col2 = st.columns(2)

        col1.metric(
            "Validation Status",
            str(status) if status is not None else "Not available"
        )

        col2.metric(
            "Citation Coverage",
            f"{coverage}%" if coverage is not None else "Not available"
        )

        if isinstance(warnings, list) and warnings:
            st.warning("Validation Warnings")
            for warning in warnings:
                st.write(f"- {warning}")
        else:
            st.success("No warning list entries were reported.")

        if isinstance(uncited, list) and uncited:
            st.subheader("Uncited Sentences")
            for sentence in uncited:
                st.write(f"- {sentence}")

        display_json(validation_data)


# --------------------------------------------------
# 11. RISK ASSESSMENT
# --------------------------------------------------

elif page == "Risk Assessment":

    st.title("⚠️ Cybersecurity Risk Assessment")

    if risk_data is None and risk_table.empty:
        st.warning("Risk assessment output was not found.")
    else:
        score = get_nested_value(
            risk_data,
            {"overall_risk_score", "overall_score", "risk_score", "score"}
        )

        level = get_nested_value(
            risk_data,
            {"overall_risk_level", "overall_level", "risk_level", "severity"}
        )

        col1, col2 = st.columns(2)

        col1.metric(
            "Overall Risk Score",
            f"{score}/100" if isinstance(score, (int, float))
            else "Not available"
        )

        col2.metric(
            "Risk Severity",
            str(level).upper() if level is not None
            else "Not available"
        )

        if isinstance(score, (int, float)):
            st.progress(max(0.0, min(float(score) / 100.0, 1.0)))

        if not risk_table.empty:
            st.subheader("Technique-wise Risk Assessment")

            st.dataframe(
                risk_table,
                use_container_width=True
            )

            # Find a suitable score column for a chart.
            score_columns = [
                column for column in risk_table.columns
                if column.lower() in {
                    "risk_score", "overall_risk_score", "score"
                }
            ]

            if score_columns:
                chart_df = risk_table.copy()
                chart_df[score_columns[0]] = pd.to_numeric(
                    chart_df[score_columns[0]],
                    errors="coerce"
                )

                chart_df = chart_df.dropna(
                    subset=[score_columns[0]]
                )

                if not chart_df.empty:
                    st.subheader("Risk Score Distribution")
                    st.bar_chart(
                        chart_df.set_index(
                            chart_df.columns[0]
                        )[score_columns[0]]
                    )

            st.download_button(
                "⬇️ Download Risk Assessment CSV",
                data=risk_table.to_csv(index=False),
                file_name="risk_assessment.csv",
                mime="text/csv"
            )

        display_json(risk_data)


# --------------------------------------------------
# 12. PROJECT INFORMATION
# --------------------------------------------------

elif page == "Project Information":

    st.title("ℹ️ Project Information")

    st.markdown("""
    ### Project Title

    **An Intelligent Cybersecurity Threat Intelligence Framework
    Using Retrieval-Augmented Generation (RAG-CyberIntel)**

    ### Technologies Used

    - Python
    - Streamlit
    - Ollama
    - Qwen 2.5 3B Local LLM
    - Nomic Embeddings
    - ChromaDB
    - Hybrid Retrieval
    - BM25
    - MITRE ATT&CK Framework
    - Pandas

    ### Main Modules

    1. PDF Ingestion
    2. Text Preprocessing and Chunking
    3. Embedding Generation and Vector Database
    4. Hybrid Retrieval
    5. Local LLM Threat Report Generation
    6. IOC Extraction
    7. MITRE ATT&CK Mapping
    8. Evidence Validation and Prompt Injection Screening
    9. Risk Assessment
    10. Streamlit Dashboard

    ### Dashboard Purpose

    This dashboard presents the outputs of the threat intelligence
    framework in a centralized and user-friendly interface.
    """)

    st.divider()

    st.caption("RAG-CyberIntel | M.Tech Final Project")
