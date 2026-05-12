# Secure Data Classification & Labelling System

A B.Tech final-year project that classifies documents by sensitivity, detects common sensitive-data patterns, applies security labels, recommends handling controls, and records audit events.

## Problem Statement

Organizations store many unstructured files without clear labels. Users may accidentally share documents containing personally identifiable information (PII), financial identifiers, credentials, medical terms, or confidential business content. This project provides an explainable system that scans text, detects sensitive indicators, assigns a label, and suggests controls before the data is stored or shared.

## Objectives

- Detect sensitive data such as email addresses, phone numbers, Aadhaar numbers, PAN numbers, payment-card candidates, API tokens, medical terms, legal terms, and business-confidential keywords.
- Assign one of four labels: `PUBLIC`, `INTERNAL`, `CONFIDENTIAL`, or `RESTRICTED`.
- Generate a portable JSON label manifest that can be attached to a file.
- Mask sensitive values in previews to reduce accidental exposure.
- Maintain an SQLite audit trail for classification activity.
- Provide both a command-line interface and a lightweight web demo.

## System Architecture

```text
User / Admin
    |
    |-- Web UI (app.py) or CLI (secure_data_classifier/cli.py)
    |
Classification Engine (secure_data_classifier/classifier.py)
    |-- Pattern Rules (secure_data_classifier/rules.py)
    |-- Label Policies (secure_data_classifier/labels.py)
    |-- Masking + Risk Scoring + Control Recommendations
    |
Audit Log (secure_data_classifier/audit.py, SQLite)
    |
JSON Label Manifest / Result Output
```

## Labels

| Label | Use case | Example controls |
| --- | --- | --- |
| `PUBLIC` | Approved for public release | Normal retention |
| `INTERNAL` | Low-risk internal project or operational data | Share only with project team/evaluators |
| `CONFIDENTIAL` | PII, medical, legal, or sensitive business data | Encrypt, RBAC, audit access |
| `RESTRICTED` | Credentials, government IDs, validated payment cards, high-risk data | Need-to-know access, masking, owner approval, credential rotation |

## Quick Start

This project uses only the Python standard library for runtime features.

```bash
python3 -m secure_data_classifier.cli --text "Student email is alice@example.com and PAN ABCDE1234F" --masked
```

Classify a file and write a label manifest:

```bash
python3 -m secure_data_classifier.cli --file sample.txt --manifest-dir manifests --actor student
```

Run the web demo:

```bash
python3 app.py
```

Open <http://127.0.0.1:8000>, paste document text, and click **Classify & Label**.

## CLI Examples

Classify a directory of UTF-8 text files:

```bash
python3 -m secure_data_classifier.cli --directory ./documents --manifest-dir ./manifests
```

View recent audit events from the web API after running the server:

```bash
curl http://127.0.0.1:8000/api/audit
```

## Example Output

```json
{
  "label": "RESTRICTED",
  "score": 65,
  "confidence": 0.72,
  "summary": "Assigned RESTRICTED with risk score 65; detected 1 CREDENTIAL, 1 PII.",
  "controls": [
    "Attach the generated label manifest to the document metadata.",
    "Encrypt the file at rest and during transfer.",
    "Restrict access using least-privilege role-based permissions.",
    "Log every read, export, and label-change event."
  ]
}
```

## Testing

Install `pytest` if it is not available, then run:

```bash
python3 -m pytest
```

You can also run a dependency-free smoke test:

```bash
python3 -m secure_data_classifier.cli --text "token=abcdef1234567890" --audit-db /tmp/classifier-audit.db
```

## Suggested Final-Year Enhancements

- Add role-based login for owner, reviewer, and administrator users.
- Add OCR support for scanned PDFs/images.
- Train an ML/NLP classifier and combine it with the current explainable rule engine.
- Add database encryption and tamper-evident audit hashes.
- Integrate with cloud storage metadata labels.
- Add dashboards for label distribution and high-risk documents.

## Repository Structure

```text
app.py                         # Lightweight web UI
secure_data_classifier/        # Core package
  audit.py                     # SQLite audit logging
  classifier.py                # Scoring, labelling, masking, manifests
  cli.py                       # Command-line interface
  labels.py                    # Label definitions and policies
  rules.py                     # Sensitive data detection rules
tests/                         # Unit tests
```
