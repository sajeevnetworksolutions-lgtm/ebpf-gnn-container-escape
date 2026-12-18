# Final M.Tech Academic Submission Checklist — `eBPF-GNN`

**Repository:** `https://github.com/sajeevnetworksolutions-lgtm/ebpf-gnn-container-escape`

---

## 1. Automated Technical & Repository Items (Completed)

- [x] **Source Code & Weights Intact:** All modules (`ebpf/`, `daemon/`, `gnn_engine/`, `dashboard/`, `k8s/`, `tests/`) and trained weights (`gnn_engine/weights/ebpf_gnn_best.pt`, `38,529` params) preserved cleanly without large duplicate binaries.
- [x] **Dataset Integrity & Determinism:** `data/provenance_corpus.json` (`SHA-256: 13F371288A2CE5BF4D87851BBC833230C0738474596BDB662DEB48575B651A03`) and `data/benchmark_dataset.pt` verified (`400` graphs, `321` signatures, `0` leakage).
- [x] **Automated Test Suite (`41/41` Passing):** Verified both in workspace and isolated fresh clone (`c3c4bf4`, `python -m pytest -v`).
- [x] **Browser & Mobile UI Verified:** Live Chromium verified all 8 preset buttons, custom `POST /api/events`, `POST /api/mitigate` + rollback, reload persistence, desktop (`1440x900`) & mobile (`375x812`) with `0` console/asset errors.
- [x] **Complete Academic Report:** [MTECH_FINAL_PROJECT_REPORT.md](MTECH_FINAL_PROJECT_REPORT.md) created covering Abstract through References & Appendices.
- [x] **Architecture Diagrams:** [ARCHITECTURE_DIAGRAMS.md](ARCHITECTURE_DIAGRAMS.md) created with 5 Mermaid pipeline/GNN/mitigation/security diagrams.
- [x] **Dataset & Model Spec:** [DATASET_AND_MODEL_DOCUMENTATION.md](DATASET_AND_MODEL_DOCUMENTATION.md) created with exact feature vector tables, parameter count, and separability disclosure.
- [x] **Demonstration Script & Guide:** [DEMONSTRATION_SCRIPT.md](DEMONSTRATION_SCRIPT.md) created (8–12 min live script covering all 8 scenarios + custom events + mitigation).
- [x] **Presentation Outline:** [PRESENTATION_OUTLINE.md](PRESENTATION_OUTLINE.md) created (14-slide defense deck outline).
- [x] **Technical Viva Bank:** [VIVA_QUESTIONS_AND_ANSWERS.md](VIVA_QUESTIONS_AND_ANSWERS.md) created (**45 technical Q&As** across all 12 examination domains).
- [x] **Installation Guide & Test Summary:** [INSTALLATION_AND_EXECUTION_GUIDE.md](INSTALLATION_AND_EXECUTION_GUIDE.md) and [TESTING_AND_VERIFICATION_SUMMARY.md](TESTING_AND_VERIFICATION_SUMMARY.md) created.
- [x] **Honest Scope & Limitations Disclosure:** [LIMITATIONS_AND_FUTURE_WORK.md](LIMITATIONS_AND_FUTURE_WORK.md) explicitly separates Windows synthetic/dry-run validation from Linux/Kubernetes blocked checks.

---

## 2. Student / University Manual Action Items (`[MANUAL INPUT REQUIRED]`)

Complete the following institutional items before binding or submitting printed/PDF university forms:

- [ ] **Title & Cover Page Customization:** Fill in University name, Department logo, Student Name, Enrollment/Roll Number, Supervisor Name, and Academic Term in [MTECH_FINAL_PROJECT_REPORT.md](MTECH_FINAL_PROJECT_REPORT.md).
- [ ] **University Certificate & Declaration Pages:** Insert official department certificate and plagiarism/anti-similarity declaration forms per university template, signed by the project guide and Head of Department.
- [ ] **Formatting Export (DOCX/PDF/LaTeX):** Export `submission/MTECH_FINAL_PROJECT_REPORT.md` into your university's required `.docx` / `.pdf` typography (margins, font sizes, headers/footers, table of contents pagination).
- [ ] **Optional Live Linux VM Demo:** If your external examiner explicitly requests live Linux kernel `make -C ebpf && sudo python3 main.py collect` telemetry instead of the Windows synthetic simulator, run the Linux instructions in [INSTALLATION_AND_EXECUTION_GUIDE.md](INSTALLATION_AND_EXECUTION_GUIDE.md) inside an Ubuntu 22.04/24.04 VM (`Linux >= 5.8`, BTF enabled).
