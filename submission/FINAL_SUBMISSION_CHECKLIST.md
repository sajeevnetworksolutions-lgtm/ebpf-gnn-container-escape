# Final M.Tech Academic Submission Checklist — `eBPF-GNN`

**Repository:** `https://github.com/sajeevnetworksolutions-lgtm/ebpf-gnn-container-escape`  
**Verified Baseline Commit:** `2d77bdace65a593015d150ac8c1257e7c24d0c0a`

---

## 1. Completed Technical Deliverables (`submission/`, `docs/`, Codebase)

- [x] **Source Code & Model Weights Intact:** All verified code (`ebpf/`, `daemon/`, `gnn_engine/`, `dashboard/`, `k8s/`, `tests/`) and `ebpf_gnn_best.pt` (`38,529` params) preserved cleanly without binary duplication.
- [x] **Dataset Integrity & Determinism:** `data/provenance_corpus.json` (`SHA-256: 13F371288A2CE5BF4D87851BBC833230C0738474596BDB662DEB48575B651A03`) & `benchmark_dataset.pt` verified (`400` graphs, `321` sigs, `0` cross-split overlap).
- [x] **Automated Regression Suite (`41/41` Passing):** All 9 test modules verified after final dashboard redesign.
- [x] **Light Mode Only Enterprise SOC Verified:** Live Chromium verified Desktop (`1440x900`), Tablet (`768x1024`), and Mobile (`375x812`) with custom `eBPF-GNN` logo ([ebpf_gnn_logo.svg](../docs/assets/ebpf_gnn_logo.svg)), `0` console/network errors, `0` page overflow, all 8 buttons, DAG inspector/controls, filters, custom `/api/events`, and 4 containment policies.
- [x] **Complete M.Tech Project Report:** [MTECH_FINAL_PROJECT_REPORT.md](MTECH_FINAL_PROJECT_REPORT.md) covering Abstract through References & Appendices.
- [x] **22-Slide Defense Presentation Outline:** [PRESENTATION_OUTLINE.md](PRESENTATION_OUTLINE.md) covering all technical, experimental, Light Mode SOC UI, and boundary slides.
- [x] **10-Minute Live Demonstration Script:** [DEMONSTRATION_SCRIPT.md](DEMONSTRATION_SCRIPT.md) updated for all Light Mode SOC features and honest disclosures.
- [x] **52 Technical Viva Q&As:** [VIVA_QUESTIONS_AND_ANSWERS.md](VIVA_QUESTIONS_AND_ANSWERS.md) covering all technical domains + challenging examiner questions.
- [x] **Architecture Diagrams:** [ARCHITECTURE_DIAGRAMS.md](ARCHITECTURE_DIAGRAMS.md) with 5 Mermaid pipeline/DAG/GraphSAGE/mitigation/security diagrams.
- [x] **Dataset & Model Documentation:** [DATASET_AND_MODEL_DOCUMENTATION.md](DATASET_AND_MODEL_DOCUMENTATION.md) with $\phi_V \in \mathbb{R}^{16}$, $\phi_E \in \mathbb{R}^{10}$, `38,529` params, and synthetic separability caveats.
- [x] **Installation, Execution & Troubleshooting Guide:** [INSTALLATION_AND_EXECUTION_GUIDE.md](INSTALLATION_AND_EXECUTION_GUIDE.md) including offline Vis.js SVG fallback & error codes.
- [x] **Testing Summary & Limitations:** [TESTING_AND_VERIFICATION_SUMMARY.md](TESTING_AND_VERIFICATION_SUMMARY.md) & [LIMITATIONS_AND_FUTURE_WORK.md](LIMITATIONS_AND_FUTURE_WORK.md) plus verified screenshots ([desktop](../docs/assets/soc_dashboard_desktop.png), [mobile](../docs/assets/soc_dashboard_mobile.png)) and [DASHBOARD_REDESIGN_REPORT.md](../docs/DASHBOARD_REDESIGN_REPORT.md).

---

## 2. Manual Student / University Action Items (`[MANUAL INPUT REQUIRED]`)

Complete the following institutional requirements per your university formatting template prior to final printed/PDF submission:

- [ ] **Cover & Title Page Fields:** Populate University name, Department logo, Student Name, Registration/Roll Number, Supervisor Name/Designation, and Academic Year inside [MTECH_FINAL_PROJECT_REPORT.md](MTECH_FINAL_PROJECT_REPORT.md).
- [ ] **Official Certificates & Signatures:** Obtain signed Department Certificate, Student Declaration, Anti-Plagiarism / Similarity Report (Turnitin/Urkund), and Viva Voce Approval Sheet.
- [ ] **University Typography Export:** Render Markdown + Mermaid diagrams + screenshots into university-prescribed `.docx` / `.pdf` layout (margins, pagination, List of Figures/Tables).
- [ ] **Optional Hardware Linux VM Demo:** Only if explicitly mandated by an external panelist, execute `make -C ebpf && sudo python3 main.py collect` inside an Ubuntu 22.04/24.04 BTF VM + `kind` cluster per [INSTALLATION_AND_EXECUTION_GUIDE.md](INSTALLATION_AND_EXECUTION_GUIDE.md).
