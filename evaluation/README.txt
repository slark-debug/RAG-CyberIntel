MODULE 12 - FINAL DOCUMENTATION AND DEMONSTRATION REPORT

Purpose:
Automatically assemble the current project outputs into a final project summary
and thesis/demo preparation report. It does not fabricate missing metrics.

Installation:
No additional third-party package is required; this module uses Python standard library.

Integration:
1. Copy the evaluation folder from this ZIP into your RAG_CyberIntel project root.
2. Ensure evaluation/__init__.py exists (the Module 11 ZIP already includes it).
3. Run from the project root:
       python -m evaluation.module12_final_report
4. Open:
       outputs/final_documentation/module12_final_project_report.md
       outputs/final_documentation/module12_project_summary.json

Dependencies:
Run the previous modules first. Module 12 reads outputs from Modules 6-9 and
Module 11 when present. Missing files are clearly listed in the report.
