from secure_data_classifier.classifier import DataClassifier


def test_restricted_for_credentials_and_pan():
    classifier = DataClassifier()
    result = classifier.classify("PAN ABCDE1234F password=superSecretToken123")

    assert result.label == "RESTRICTED"
    assert result.score >= 55
    assert any(finding.rule_name == "Indian PAN" for finding in result.findings)
    assert any(finding.rule_name == "API Key / Token" for finding in result.findings)


def test_credit_card_requires_luhn_checksum():
    classifier = DataClassifier()
    invalid = classifier.classify("Card 4111111111111112")
    valid = classifier.classify("Card 4111 1111 1111 1111")

    assert not any(finding.rule_name == "Credit Card Number" for finding in invalid.findings)
    assert any(finding.rule_name == "Credit Card Number" for finding in valid.findings)
    assert valid.label == "RESTRICTED"


def test_public_announcement_is_not_overclassified():
    classifier = DataClassifier()
    result = classifier.classify("Public press announcement about the college project showcase.")

    assert result.label == "INTERNAL"
    assert result.findings == []


def test_masked_text_hides_sensitive_values():
    classifier = DataClassifier()
    masked = classifier.masked_text("Email alice@example.com and token=abcdef1234567890")

    assert "alice@example.com" not in masked
    assert "abcdef1234567890" not in masked
    assert "***" in masked
