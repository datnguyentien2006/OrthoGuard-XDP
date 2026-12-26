OrthoGuard-XDP v2 Phase 7 automated README truth audit + pytest receipt
date_utc:
2026-12-26T09:10:35Z
== python3 scripts/v2_phase7_audit_readme.py ==
== phase7 README audit ==
readme: /mnt/c/OrthoGuard-XDP/README.md
readme_bytes: 39888
cr_bytes: 0
-- links and images --
relative links: 18 (unique 13)
relative images: 7
broken links (0): []
-- lexical (Anti-Paperware) --
lexical violations (0): []
-- headline numbers vs receipts --
number checks: 99 passed, 0 failed
drift (0): []
-- legacy cross-layer tokens --
legacy tokens present (8/8): []
-- summary --
failures: 0
PHASE7_README_AUDIT: PASS
readme_audit_rc=0
== python3 scripts/v2_phase7_audit_readme.py --json (summary) ==
{
 "verdict": "PASS",
 "readme_bytes": 39888,
 "cr_bytes": 0,
 "relative_link_count": 18,
 "relative_image_count": 7,
 "broken_links": [],
 "lexical_violations": [],
 "number_checks_passed": 99,
 "number_checks_failed": 0,
 "drift": [],
 "legacy_tokens_present": 8,
 "legacy_tokens_missing": [],
 "failures": []
}
json_rc=0
== python3 -m pytest tests/v2/test_phase7_readme.py tests/v2/test_phase5b_paper.py tests/v2/test_phase5_figures.py -v ==
============================= test session starts ==============================
platform linux -- Python 3.12.3, pytest-9.2.0, pluggy-1.7.0 -- /usr/bin/python3
cachedir: .pytest_cache
rootdir: /mnt/c/OrthoGuard-XDP
plugins: anyio-4.15.1
collecting ... collected 61 items

tests/v2/test_phase7_readme.py::test_phase7_readme_audit_passes PASSED   [  1%]
tests/v2/test_phase7_readme.py::test_phase7_readme_lf_and_required_content PASSED [  3%]
tests/v2/test_phase7_readme.py::test_phase7_broken_link_and_image_detected PASSED [  4%]
tests/v2/test_phase7_readme.py::test_phase7_lexical_violations_detected_and_negation_allowed PASSED [  6%]
tests/v2/test_phase7_readme.py::test_phase7_numeric_drift_detected PASSED [  8%]
tests/v2/test_phase7_readme.py::test_phase7_missing_readme_is_structured_failure PASSED [  9%]
tests/v2/test_phase7_readme.py::test_phase7_crlf_detected PASSED         [ 11%]
tests/v2/test_phase7_readme.py::test_phase7_legacy_block_frozen_hash PASSED [ 13%]
tests/v2/test_phase7_readme.py::test_phase7_legacy_block_edit_fails_hash PASSED [ 14%]
tests/v2/test_phase7_readme.py::test_phase7_extended_drift_mutations_detected PASSED [ 16%]
tests/v2/test_phase7_readme.py::test_phase7_lexical_clause_scoped_negation PASSED [ 18%]
tests/v2/test_phase7_readme.py::test_phase7_lexical_abbreviation_not_sentence_end PASSED [ 19%]
tests/v2/test_phase7_readme.py::test_phase7_negated_then_unnegated_sentence_fails PASSED [ 21%]
tests/v2/test_phase7_readme.py::test_phase7_link_containment_and_absolute_targets PASSED [ 22%]
tests/v2/test_phase7_readme.py::test_phase7_default_readme_cwd_independent PASSED [ 24%]
tests/v2/test_phase7_readme.py::test_phase7_malformed_receipt_structured_failure PASSED [ 26%]
tests/v2/test_phase7_readme.py::test_phase7_green_verdict_gates_flipped_fail PASSED [ 27%]
tests/v2/test_phase7_readme.py::test_phase7_lexical_table_cell_boundary PASSED [ 29%]
tests/v2/test_phase7_readme.py::test_phase7_number_forms_sign_and_tiny PASSED [ 31%]
tests/v2/test_phase7_readme.py::test_phase7_invalid_utf8_receipt_structured_failure PASSED [ 32%]
tests/v2/test_phase5b_paper.py::test_phase5b_files_present_and_compile PASSED [ 34%]
tests/v2/test_phase5b_paper.py::test_phase5b_tex_audit_passes PASSED     [ 36%]
tests/v2/test_phase5b_paper.py::test_phase5b_auditor_catches_defects PASSED [ 37%]
tests/v2/test_phase5b_paper.py::test_phase5b_headline_numbers_match_receipts PASSED [ 39%]
tests/v2/test_phase5b_paper.py::test_phase5b_frozen_paper_untouched PASSED [ 40%]
tests/v2/test_phase5b_paper.py::test_phase5b_sentence_splitter_and_negation_scope PASSED [ 42%]
tests/v2/test_phase5b_paper.py::test_phase5b_tex_has_token_trailing_punctuation PASSED [ 44%]
tests/v2/test_phase5b_paper.py::test_phase5b_caption_and_next_sentence_regression PASSED [ 45%]
tests/v2/test_phase5b_paper.py::test_phase5b_same_sentence_negation PASSED [ 47%]
tests/v2/test_phase5b_paper.py::test_phase5b_comment_stripping_and_escaped_percent PASSED [ 49%]
tests/v2/test_phase5b_paper.py::test_phase5b_duplicate_label_and_bib_keys_fail PASSED [ 50%]
tests/v2/test_phase5b_paper.py::test_phase5b_non_dict_receipt_json_fails PASSED [ 52%]
tests/v2/test_phase5b_paper.py::test_phase5b_latency_null_stats_fails_structured PASSED [ 54%]
tests/v2/test_phase5b_paper.py::test_phase5b_t4_non_dict_trial_entry_fails_structured PASSED [ 55%]
tests/v2/test_phase5b_paper.py::test_phase5b_t4_non_dict_summary_fails_structured PASSED [ 57%]
tests/v2/test_phase5b_paper.py::test_phase5b_missing_tex_and_receipts_fail_loud PASSED [ 59%]
tests/v2/test_phase5b_paper.py::test_phase5b_temp_copy_without_receipts_fails_loud PASSED [ 60%]
tests/v2/test_phase5b_paper.py::test_phase5b_latency_ratio_string_median PASSED [ 62%]
tests/v2/test_phase5b_paper.py::test_phase5b_zero_failure_checks_are_explicit PASSED [ 63%]
tests/v2/test_phase5b_paper.py::test_phase6_main_body_jargon_clean PASSED [ 65%]
tests/v2/test_phase5b_paper.py::test_phase6_main_body_jargon_detection_and_scope PASSED [ 67%]
tests/v2/test_phase5b_paper.py::test_phase6_log_hygiene_clean_and_boundaries PASSED [ 68%]
tests/v2/test_phase5b_paper.py::test_phase6_log_hygiene_defects_missing_marker_and_missing_file PASSED [ 70%]
tests/v2/test_phase5b_paper.py::test_phase6_jargon_tex_spacing_variants PASSED [ 72%]
tests/v2/test_phase5b_paper.py::test_phase6_main_body_bounds_ignore_preamble PASSED [ 73%]
tests/v2/test_phase5b_paper.py::test_phase6_log_hygiene_page_count_requirements PASSED [ 75%]
tests/v2/test_phase5_figures.py::test_phase5_stage2_files_present_and_compile PASSED [ 77%]
tests/v2/test_phase5_figures.py::test_phase5_source_receipts_present_and_zero_drift PASSED [ 78%]
tests/v2/test_phase5_figures.py::test_phase5_figure_script_has_no_hardcoded_metrics PASSED [ 80%]
tests/v2/test_phase5_figures.py::test_phase5_latency_stats_artifact PASSED [ 81%]
tests/v2/test_phase5_figures.py::test_phase5_t4_stats_artifact PASSED    [ 83%]
tests/v2/test_phase5_figures.py::test_phase5_figures_exist_nonempty_300dpi PASSED [ 85%]
tests/v2/test_phase5_figures.py::test_phase5_artifact_json_is_readable_receipt_provenance PASSED [ 86%]
tests/v2/test_phase5_figures.py::test_phase5_fig3_rejects_non_monotone_and_inconsistent_iqr PASSED [ 88%]
tests/v2/test_phase5_figures.py::test_phase5_save_figure_uses_dpi_300_for_pdf_and_png PASSED [ 90%]
tests/v2/test_phase5_figures.py::test_phase5_figures_missing_or_empty_receipt_aborts_without_writing PASSED [ 91%]
tests/v2/test_phase5_figures.py::test_phase5_bench_missing_input_writes_no_receipt PASSED [ 93%]
tests/v2/test_phase5_figures.py::test_phase5_bench_latency_failed_trial_bookkeeping PASSED [ 95%]
tests/v2/test_phase5_figures.py::test_phase5_bench_t4_failed_trial_bookkeeping PASSED [ 96%]
tests/v2/test_phase5_figures.py::test_phase5_bench_t4_teardown_and_rmtree_failure_bookkeeping PASSED [ 98%]
tests/v2/test_phase5_figures.py::test_phase5_bench_t4_all_work_dirs_removed_gates_ok PASSED [100%]

============================= 61 passed in 27.54s ==============================
pytest_rc=0
== README.md stats ==
bytes=39888 lines=700 words=5241 cr_bytes=0
== git status --short ==
 M README.md
?? docs/receipts/v2/phase7/
?? "paper/OrthoGuard_XDP (en).pdf"
?? "paper/orthoguard_xdp (en).md"
?? "paper/orthoguard_xdp (en).tex"
?? "paper/orthoguard_xdp (vi).md"
?? "paper/orthoguard_xdp (vi).tex"
?? scripts/v2_phase7_audit_readme.py
?? tests/v2/test_phase7_readme.py
