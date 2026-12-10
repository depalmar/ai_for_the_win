#!/usr/bin/env python3
"""Tests for Lab 10: Phishing Email Classifier."""

import sys
from pathlib import Path

import pandas as pd
import pytest

# Clear any existing 'main' module and lab paths to avoid conflicts
for key in list(sys.modules.keys()):
    if key == "main" or key.startswith("main."):
        del sys.modules[key]

# Remove any existing lab paths from sys.path
sys.path = [p for p in sys.path if "/labs/lab" not in p]

# Add this lab's path
lab_path = str(Path(__file__).parent.parent / "labs" / "lab10-phishing-classifier" / "solution")
sys.path.insert(0, lab_path)

from main import (  # noqa: E402 - must follow the sys.path setup above
    build_feature_matrix,
    count_risky_files,
    count_urls,
    evaluate_model,
    extract_custom_features,
    has_attachment_lure,
    has_urgency,
    load_data,
    predict_phishing,
    preprocess_dataset,
    preprocess_text,
    requests_sensitive_info,
    train_classifier,
)

LAB_DATA = (
    Path(__file__).parent.parent / "labs" / "lab10-phishing-classifier" / "data" / "emails.csv"
)


@pytest.fixture
def sample_emails():
    """Create sample email data for testing."""
    return pd.DataFrame(
        {
            "text": [
                "Dear user, your account has been compromised. Click here immediately: http://evil.com/steal",
                "Hi John, please review the attached quarterly report and let me know your thoughts. Best, Sarah",
                "URGENT: Your bank account will be suspended! Verify now at http://phishing.site/verify",
                "Meeting reminder: Team sync tomorrow at 2pm in Conference Room B",
                "Congratulations! You've won $1,000,000! Send your details to claim: winner@scam.com",
                "The project deadline has been extended to next Friday. Please update your tasks accordingly.",
                "Your password expires in 24 hours. Click here to reset: http://fake-bank.com/reset",
                "Thanks for lunch yesterday! Let's catch up again next week.",
            ],
            "label": [1, 0, 1, 0, 1, 0, 1, 0],
        }
    )


@pytest.fixture
def sample_csv_file(tmp_path, sample_emails):
    """Create a temporary CSV file with sample data."""
    filepath = tmp_path / "test_emails.csv"
    sample_emails.to_csv(filepath, index=False)
    return str(filepath)


class TestDataLoading:
    """Tests for data loading functions."""

    def test_load_data(self, sample_csv_file):
        """Test loading email data from CSV."""
        df = load_data(sample_csv_file)

        assert df is not None
        assert isinstance(df, pd.DataFrame)
        assert "text" in df.columns
        assert "label" in df.columns
        assert len(df) == 8

    def test_load_data_handles_missing_values(self, tmp_path):
        """Test that missing values are handled."""
        data = pd.DataFrame({"text": ["Valid email", None, "Another email"], "label": [0, 1, None]})
        filepath = tmp_path / "test_missing.csv"
        data.to_csv(filepath, index=False)

        df = load_data(str(filepath))

        # Should drop rows with missing text or label
        assert len(df) <= 3


class TestTextPreprocessing:
    """Tests for text preprocessing."""

    def test_preprocess_lowercase(self):
        """Test that text is converted to lowercase."""
        result = preprocess_text("HELLO WORLD")
        assert result == result.lower()

    def test_preprocess_removes_urls(self):
        """Test URL removal."""
        text = "Click here http://malicious.com/steal to claim"
        result = preprocess_text(text)
        assert "http" not in result
        assert "malicious" not in result

    def test_preprocess_removes_email_addresses(self):
        """Test email address removal."""
        text = "Contact us at support@company.com for help"
        result = preprocess_text(text)
        assert "@" not in result

    def test_preprocess_removes_html(self):
        """Test HTML tag removal."""
        text = "<p>Hello <b>World</b></p>"
        result = preprocess_text(text)
        assert "<" not in result
        assert ">" not in result

    def test_preprocess_handles_empty_input(self):
        """Test handling of empty or None input."""
        assert preprocess_text("") == ""
        assert preprocess_text(None) == ""


class TestFeatureExtraction:
    """Tests for feature extraction."""

    def test_extract_custom_features(self, sample_emails):
        """Test custom feature extraction."""
        features = extract_custom_features(sample_emails)

        assert features is not None
        assert len(features) == len(sample_emails)

    def test_custom_features_detect_urgency(self):
        """Test that urgency words are detected."""
        urgent_email = pd.DataFrame(
            {"text": ["URGENT: Act immediately or your account expires!"], "label": [1]}
        )

        features = extract_custom_features(urgent_email)

        # Should have non-zero urgency feature
        assert features is not None

    def test_build_feature_matrix(self, sample_emails):
        """Test building the complete feature matrix."""
        X, vectorizer = build_feature_matrix(sample_emails)

        assert X is not None
        assert vectorizer is not None
        # Feature matrix should have same number of rows as emails
        assert X.shape[0] == len(sample_emails)


class TestModelTraining:
    """Tests for model training."""

    def test_train_classifier(self, sample_emails):
        """Test classifier training."""
        X, _ = build_feature_matrix(sample_emails)
        y = sample_emails["label"].values

        model = train_classifier(X, y)

        assert model is not None

    def test_model_can_predict(self, sample_emails):
        """Test that trained model can make predictions."""
        X, vectorizer = build_feature_matrix(sample_emails)
        y = sample_emails["label"].values

        model = train_classifier(X, y)
        predictions = model.predict(X)

        assert len(predictions) == len(sample_emails)
        assert all(p in [0, 1] for p in predictions)


class TestModelEvaluation:
    """Tests for model evaluation."""

    def test_evaluate_model(self, sample_emails):
        """Test model evaluation."""
        X, _ = build_feature_matrix(sample_emails)
        y = sample_emails["label"].values

        model = train_classifier(X, y)
        predictions = model.predict(X)

        metrics = evaluate_model(y, predictions)

        assert metrics is not None
        assert "accuracy" in metrics
        assert 0 <= metrics["accuracy"] <= 1


class TestPhishingDetection:
    """Integration tests for phishing detection."""

    def test_phishing_vs_legitimate(self, sample_emails):
        """Test that model can distinguish phishing from legitimate."""
        X, _ = build_feature_matrix(sample_emails)
        y = sample_emails["label"].values

        model = train_classifier(X, y)
        predictions = model.predict(X)

        # Model should predict at least one of each class
        assert 0 in predictions
        assert 1 in predictions


class TestKeywordAndUrlFeatures:
    """Keyword features match whole words; URLs count with or without a scheme."""

    @pytest.mark.parametrize(
        "text, expected",
        [
            ("Act immediately or your account will be closed", 1),
            ("Immediate action required on your mailbox", 1),
            ("I confirmed the dinner reservation for Friday", 0),
            ("This is an important update about the holiday party", 0),
        ],
    )
    def test_has_urgency(self, text, expected):
        assert has_urgency(text) == expected

    @pytest.mark.parametrize(
        "text, expected",
        [
            ("Enter your PIN to unlock the account", 1),
            ("Your shopping order has shipped", 0),
        ],
    )
    def test_requests_sensitive_info(self, text, expected):
        assert requests_sensitive_info(text) == expected

    @pytest.mark.parametrize(
        "text, expected",
        [
            ("Sign in at http://evil.example/login now", 1),
            ("Sign in at paypa1-secure.com/verify now", 1),
            ("Visit www.example-bank.com for details", 1),
            ("Email jane.doe@company.com with questions", 0),
            ("The report is in invoice.zip", 0),
        ],
    )
    def test_count_urls(self, text, expected):
        assert count_urls(text) == expected

    def test_attachment_lure_and_risky_files(self):
        lure = "Open the attached Invoice.docm and enable macros"
        assert has_attachment_lure(lure) == 1
        assert count_risky_files(lure) == 1

        benign = "Lunch is at noon in the cafeteria"
        assert has_attachment_lure(benign) == 0
        assert count_risky_files(benign) == 0


@pytest.fixture(scope="module")
def trained_lab_model():
    """Train the classifier once on the lab's own dataset."""
    df = preprocess_dataset(load_data(str(LAB_DATA)))
    X, vectorizer = build_feature_matrix(df)
    model = train_classifier(X, df["label"])
    return model, vectorizer


class TestRealisticEmails:
    """End-to-end predictions on realistic, unseen emails (1 = phishing/malicious, 0 = benign)."""

    MALWARE_LINK_EMAIL = (
        "Your DHL shipment is on hold due to an incomplete address. Download the delivery "
        "form and run it to reschedule: http://dhl-parcel-track.top/Delivery_Form.exe"
    )
    MALWARE_ATTACHMENT_EMAIL = (
        "Hello, please find attached the overdue invoice INV-20931. Open the attached "
        "Invoice_20931.zip and enable macros to view the document. The archive password is 4471."
    )
    BENIGN_EMAIL = (
        "Hi team, the agenda for Thursday's planning meeting is in the shared drive. "
        "Lunch will be provided. Thanks, Maria"
    )
    PHISHING_LINK_EMAIL = (
        "Your Microsoft 365 password expires today. To keep your current password, sign in "
        "here: http://micros0ft-365-login.com/keep-password"
    )

    def test_malware_delivery_link_is_flagged(self, trained_lab_model):
        """An email pushing a link to an executable payload is classified malicious."""
        model, vectorizer = trained_lab_model
        prediction, confidence = predict_phishing(model, vectorizer, self.MALWARE_LINK_EMAIL)
        assert prediction == 1
        assert 0.5 <= confidence <= 1.0

    def test_malware_delivery_attachment_is_flagged(self, trained_lab_model):
        """An invoice lure asking to open a zipped attachment and enable macros is malicious,
        even though it contains no URL."""
        model, vectorizer = trained_lab_model
        prediction, confidence = predict_phishing(model, vectorizer, self.MALWARE_ATTACHMENT_EMAIL)
        assert prediction == 1
        assert 0.5 <= confidence <= 1.0

    def test_benign_email_is_not_flagged(self, trained_lab_model):
        """A routine internal email with no links or requests is classified legitimate."""
        model, vectorizer = trained_lab_model
        prediction, confidence = predict_phishing(model, vectorizer, self.BENIGN_EMAIL)
        assert prediction == 0
        assert 0.5 <= confidence <= 1.0

    def test_phishing_link_is_flagged(self, trained_lab_model):
        """A credential-harvesting email with a typosquatted login link is classified phishing."""
        model, vectorizer = trained_lab_model
        prediction, confidence = predict_phishing(model, vectorizer, self.PHISHING_LINK_EMAIL)
        assert prediction == 1
        assert 0.5 <= confidence <= 1.0


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
