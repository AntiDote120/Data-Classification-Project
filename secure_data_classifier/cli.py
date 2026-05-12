"""Command line interface for secure data classification."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys

from .audit import AuditEvent, AuditLog
from .classifier import DataClassifier


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Classify and label sensitive data.")
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--text", help="Text content to classify.")
    source.add_argument("--file", type=Path, help="Path to a UTF-8 text file to classify.")
    source.add_argument("--directory", type=Path, help="Directory of UTF-8 text files to classify.")
    parser.add_argument("--manifest-dir", type=Path, help="Write label manifest JSON files to this directory.")
    parser.add_argument("--audit-db", type=Path, default=Path("audit.db"), help="SQLite audit database path.")
    parser.add_argument("--actor", default="cli-user", help="Actor name for audit events.")
    parser.add_argument("--masked", action="store_true", help="Also print masked text for text/file inputs.")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    classifier = DataClassifier()
    audit_log = AuditLog(args.audit_db)

    if args.directory:
        results = []
        for file_path in sorted(path for path in args.directory.rglob("*") if path.is_file()):
            try:
                text = file_path.read_text(encoding="utf-8")
            except UnicodeDecodeError:
                continue
            result = classifier.classify(text)
            _record(audit_log, args.actor, file_path.name, result)
            _write_manifest(args.manifest_dir, file_path.name, classifier.create_label_manifest(file_path.name, text))
            results.append({"file": str(file_path), **result.to_dict()})
        print(json.dumps(results, indent=2, sort_keys=True))
        return 0

    document_name = "inline-text"
    if args.file:
        document_name = args.file.name
        text = args.file.read_text(encoding="utf-8")
    else:
        text = args.text or ""

    result = classifier.classify(text)
    _record(audit_log, args.actor, document_name, result)
    _write_manifest(args.manifest_dir, document_name, classifier.create_label_manifest(document_name, text))
    print(result.to_json())
    if args.masked:
        print("\nMasked preview:")
        print(classifier.masked_text(text))
    return 0


def _record(audit_log: AuditLog, actor: str, document_name: str, result) -> None:
    audit_log.record(
        AuditEvent(
            actor=actor,
            action="CLASSIFY",
            document_name=document_name,
            label=result.label,
            score=result.score,
            content_hash=result.content_hash,
        )
    )


def _write_manifest(manifest_dir: Path | None, document_name: str, manifest: dict[str, object]) -> None:
    if not manifest_dir:
        return
    manifest_dir.mkdir(parents=True, exist_ok=True)
    safe_name = Path(document_name).name.replace(" ", "_")
    output_path = manifest_dir / f"{safe_name}.label.json"
    output_path.write_text(json.dumps(manifest, indent=2, sort_keys=True), encoding="utf-8")


if __name__ == "__main__":
    sys.exit(main())
