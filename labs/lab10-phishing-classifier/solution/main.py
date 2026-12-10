#!/usr/bin/env python3
"""
Lab 10: Phishing Email Classifier - Solution

This lab implements a machine learning-based phishing email classifier.

The classifier uses two types of features:
1. TF-IDF (Term Frequency-Inverse Document Frequency): Captures which words
   appear in the email and how unique they are across all emails
2. Custom features: Domain-specific indicators like urgency language,
   URL counts, requests for sensitive information, and malware-delivery
   lures (attachments, macros, risky file types)

Together, these features help the model distinguish phishing emails
(designed to trick users) from legitimate business emails.
"""

import re
from pathlib import Path
from typing import List, Tuple

import nltk
import numpy as np
import pandas as pd
from nltk.corpus import stopwords
from nltk.stem import PorterStemmer
from scipy.sparse import csr_matrix, hstack
from sklearn.ensemble import RandomForestClassifier
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.metrics import accuracy_score, classification_report, confusion_matrix
from sklearn.model_selection import train_test_split

# Ensure NLTK data is available for text processing
# NLTK (Natural Language Toolkit) provides stopwords and stemming capabilities
try:
    stopwords.words("english")
except LookupError:
    nltk.download("stopwords")

# Build these once at import time; recreating them for every email is slow
STOP_WORDS = set(stopwords.words("english"))
STEMMER = PorterStemmer()


# =============================================================================
# Task 1: Load and Explore Data - SOLUTION
# =============================================================================
# Understanding your data is the first step in any ML project.
# For phishing detection, we need to know:
# - How many emails we have (more data = better model)
# - The balance between phishing and legitimate (imbalanced data needs special handling)
# - Average characteristics of each class (helps identify useful features)


def load_data(filepath: str) -> pd.DataFrame:
    """
    Load email dataset from CSV.

    The dataset has two columns:
    - text: The raw email content
    - label: 1 = phishing, 0 = legitimate

    Returns a cleaned DataFrame ready for preprocessing.
    """
    df = pd.read_csv(filepath)

    # Handle missing values - ML models can't process None/NaN values
    # dropna removes rows where text or label is missing
    df = df.dropna(subset=["text", "label"])

    # Ensure correct types - prevents errors during processing
    df["label"] = df["label"].astype(int)
    df["text"] = df["text"].astype(str)

    print(f"Loaded {len(df)} emails")
    return df


def explore_data(df: pd.DataFrame) -> None:
    """Print exploratory statistics about the dataset."""
    print(f"\nDataset shape: {df.shape}")

    # Label distribution
    print("\nLabel distribution:")
    label_counts = df["label"].value_counts()
    total = len(df)
    for label, count in label_counts.items():
        label_name = "Phishing" if label == 1 else "Legitimate"
        print(f"  {label_name}: {count} ({count / total:.1%})")

    # Average text length
    print("\nAverage text length:")
    for label in [0, 1]:
        avg_len = df[df["label"] == label]["text"].str.len().mean()
        label_name = "Phishing" if label == 1 else "Legitimate"
        print(f"  {label_name}: {avg_len:.0f} characters")


# =============================================================================
# Task 2: Preprocess Text - SOLUTION
# =============================================================================
# Text preprocessing is CRITICAL for NLP/ML. Raw email text contains noise
# that can confuse models:
# - HTML tags (<p>, <a>) - structural, not semantic
# - URLs - already captured as a feature, text content not useful
# - Case variations - "URGENT" and "urgent" should be treated the same
# - Stopwords - "the", "and", "is" appear everywhere, provide no signal
#
# Preprocessing transforms messy text into clean, normalized input.


def preprocess_text(text: str) -> str:
    """
    Clean and normalize email text for ML processing.

    This function performs several important transformations:
    1. Lowercasing - normalizes case variations
    2. HTML removal - strips web formatting
    3. URL/email removal - these are handled by custom features
    4. Stopword removal - removes common words that don't indicate phishing
    5. Stemming - reduces words to their root form
       (e.g., "running", "runs", "ran" → "run")

    Why each step matters:
    - Without lowercasing: "URGENT" and "urgent" are different tokens
    - Without HTML removal: <a>, <p> would be learned as words
    - Stopwords like "the", "a" appear equally in both classes
    - Stemming reduces vocabulary size, improving model generalization
    """
    if not isinstance(text, str):
        return ""

    # Convert to lowercase - "URGENT" and "urgent" mean the same thing
    text = text.lower()

    # Remove HTML tags - we want content, not formatting
    text = re.sub(r"<[^>]+>", " ", text)

    # Remove URLs - we count these separately as a custom feature
    text = re.sub(r'https?://[^\s<>"{}|\\^`\[\]]+', " ", text)

    # Remove email addresses - same reason as URLs
    text = re.sub(r"\S+@\S+", " ", text)

    # Remove special characters and digits - keep only letters
    # Numbers rarely help distinguish phishing vs legitimate
    text = re.sub(r"[^a-zA-Z\s]", " ", text)

    # Tokenize - split text into individual words
    words = text.split()

    # Remove stopwords - common words that appear equally in both classes
    # Examples: "the", "and", "is", "to" - these don't indicate phishing
    words = [w for w in words if w not in STOP_WORDS and len(w) > 2]

    # Stemming - reduce words to their root form
    # "verifying" → "verifi", "verification" → "verifi"
    # This helps the model recognize related words as the same concept
    words = [STEMMER.stem(w) for w in words]

    return " ".join(words)


def preprocess_dataset(df: pd.DataFrame) -> pd.DataFrame:
    """Apply preprocessing to entire dataset."""
    df = df.copy()
    df["clean_text"] = df["text"].apply(preprocess_text)
    return df


# =============================================================================
# Task 3: Extract Features - SOLUTION
# =============================================================================
# Feature engineering is where domain expertise matters most!
#
# Phishing emails have distinct characteristics that TF-IDF alone won't capture:
# - They create urgency ("act now", "suspended") to prevent careful thinking
# - They request sensitive info (passwords, credit cards)
# - They often contain URLs to malicious sites
# - They may use ALL CAPS to appear threatening
#
# These custom features encode security-specific knowledge into the model.

# Urgency words - phishing creates artificial time pressure
# Legitimate businesses rarely demand immediate action via email
URGENCY_WORDS = [
    "urgent",
    # Matching is whole-word, so list word forms separately
    "immediate",
    "immediately",
    "action required",
    "act now",
    "limited time",
    "expires",
    "suspended",
    "verify",
    "confirm",
    "alert",
    "warning",
    "critical",
    "deadline",
    "asap",
]

# Sensitive info requests - legitimate companies don't ask for these via email
# Banks, PayPal, etc. will NEVER ask you to email your password
SENSITIVE_WORDS = [
    "password",
    "credit card",
    "ssn",
    "social security",
    "bank account",
    "pin",
    "login",
    "credentials",
    "verify your",
    "confirm your",
    "update your",
    "billing",
    "payment",
]

# Malware-delivery lures - the email's goal is to get a file opened or run,
# not to steal credentials. Often there's no link at all, just an attachment.
ATTACHMENT_LURE_WORDS = [
    "attached",
    "attachment",
    "open the file",
    "enable macros",
    "enable content",
    "enable editing",
    "archive password",
    "zip password",
    "download the",
    "run the",
]

# File types commonly used to deliver malware (executables, scripts,
# macro-enabled Office docs, archives and disk images that bypass filters)
RISKY_EXTENSIONS = [
    "exe",
    "scr",
    "msi",
    "bat",
    "cmd",
    "ps1",
    "vbs",
    "js",
    "jse",
    "wsf",
    "hta",
    "lnk",
    "iso",
    "img",
    "vhd",
    "zip",
    "rar",
    "7z",
    "docm",
    "xlsm",
    "pptm",
]


def _keyword_pattern(keywords: List[str]) -> re.Pattern:
    """
    Build one case-insensitive regex that matches any keyword as whole words.

    Plain substring matching causes false positives: "pin" would match
    "shopping" and "confirm" would match "confirmed reservation".
    """
    alternatives = "|".join(re.escape(k) for k in keywords)
    return re.compile(rf"\b(?:{alternatives})\b", re.IGNORECASE)


URGENCY_PATTERN = _keyword_pattern(URGENCY_WORDS)
SENSITIVE_PATTERN = _keyword_pattern(SENSITIVE_WORDS)
ATTACHMENT_LURE_PATTERN = _keyword_pattern(ATTACHMENT_LURE_WORDS)
RISKY_FILE_PATTERN = re.compile(rf"\w\.(?:{'|'.join(RISKY_EXTENSIONS)})\b", re.IGNORECASE)

# A URL is either scheme-prefixed (http://...), www-prefixed, or a bare
# domain followed by a path (paypa1-secure.com/verify). The lookbehind skips
# email addresses; requiring a path on bare domains skips filenames like
# "invoice.zip".
URL_PATTERN = re.compile(
    r"https?://[^\s<>\"{}|\\^`\[\]]+"
    r"|(?<![@\w.-])www\.[a-z0-9-]+(?:\.[a-z0-9-]+)+[^\s<>\"]*"
    r"|(?<![@\w./-])[a-z0-9-]+(?:\.[a-z0-9-]+)*\.[a-z]{2,}/[^\s<>\"]*",
    re.IGNORECASE,
)


def count_urls(text: str) -> int:
    """
    Count number of URLs in text, including ones written without http://.

    Why this matters:
    - Phishing emails often contain multiple URLs trying to get clicks
    - Legitimate emails typically have 0-2 relevant URLs
    - Many URLs in an email is suspicious
    - Attackers often drop the scheme ("paypa1-secure.com/verify") because
      mail clients still auto-link it
    """
    return len(URL_PATTERN.findall(str(text)))


def has_urgency(text: str) -> int:
    """
    Check if text contains urgency language.

    Why this matters:
    - Phishers want you to act fast before you think
    - "Your account will be suspended in 24 hours!"
    - Creates fear and bypasses critical thinking

    Returns: 1 if urgency words found, 0 otherwise
    """
    return int(bool(URGENCY_PATTERN.search(str(text))))


def requests_sensitive_info(text: str) -> int:
    """
    Check if text requests sensitive information.

    Why this matters:
    - The primary goal of phishing is to steal credentials/info
    - Legitimate companies NEVER ask for passwords via email
    - Any email asking for sensitive info is suspicious

    Returns: 1 if sensitive info requested, 0 otherwise
    """
    return int(bool(SENSITIVE_PATTERN.search(str(text))))


def has_attachment_lure(text: str) -> int:
    """
    Check if text pushes the reader to open, enable or run a file.

    Why this matters:
    - Malware delivery emails ("open the attached invoice and enable
      macros") often contain no links, so URL features miss them
    - Password-protected archives are used to slip past attachment scanners

    Returns: 1 if attachment lure language found, 0 otherwise
    """
    return int(bool(ATTACHMENT_LURE_PATTERN.search(str(text))))


def count_risky_files(text: str) -> int:
    """
    Count references to file types commonly used to deliver malware.

    Why this matters:
    - Legitimate business email rarely asks you to run an .exe or open a
      macro-enabled .docm, and links ending in .exe or .iso are a strong
      malware signal

    Returns: number of risky file references
    """
    return len(RISKY_FILE_PATTERN.findall(str(text)))


def calculate_caps_ratio(text: str) -> float:
    """
    Calculate ratio of uppercase letters.

    Why this matters:
    - Phishing emails often use ALL CAPS to appear threatening
    - "YOUR ACCOUNT HAS BEEN COMPROMISED!!!"
    - Professional emails maintain normal capitalization

    Returns: Float between 0.0 and 1.0
    """
    text = str(text)
    alpha_chars = [c for c in text if c.isalpha()]
    if not alpha_chars:
        return 0.0
    upper_count = sum(1 for c in alpha_chars if c.isupper())
    return upper_count / len(alpha_chars)


def has_html(text: str) -> int:
    """
    Check if text contains HTML tags.

    Why this matters:
    - Phishing emails often use HTML to hide malicious URLs
    - <a href="evil.com">Click here to verify your account</a>
    - Plain text emails are generally safer

    Returns: 1 if HTML found, 0 otherwise
    """
    return int(bool(re.search(r"<[^>]+>", str(text))))


def extract_custom_features(df: pd.DataFrame) -> pd.DataFrame:
    """Extract phishing-relevant features from emails."""
    features = pd.DataFrame(index=df.index)

    features["url_count"] = df["text"].apply(count_urls)
    features["has_urgency"] = df["text"].apply(has_urgency)
    features["requests_sensitive"] = df["text"].apply(requests_sensitive_info)
    features["text_length"] = df["text"].str.len()
    features["word_count"] = df["text"].str.split().str.len()
    features["caps_ratio"] = df["text"].apply(calculate_caps_ratio)
    features["has_html"] = df["text"].apply(has_html)
    features["has_attachment_lure"] = df["text"].apply(has_attachment_lure)
    features["risky_file_count"] = df["text"].apply(count_risky_files)
    features["exclamation_count"] = df["text"].str.count("!")
    features["question_count"] = df["text"].str.count(r"\?")

    return features


# =============================================================================
# Task 4: Train Classifier - SOLUTION
# =============================================================================
# We use Random Forest for several reasons:
# 1. Handles mixed feature types well (TF-IDF + custom features)
# 2. Resistant to overfitting with proper hyperparameters
# 3. Provides feature importances for explainability
# 4. Works well with imbalanced classes (class_weight="balanced")
#
# TF-IDF (Term Frequency-Inverse Document Frequency) converts text to numbers:
# - TF: How often a word appears in THIS email
# - IDF: How rare the word is across ALL emails
# - TF-IDF = TF × IDF (common words in THIS email but rare overall get high scores)


def build_feature_matrix(
    df: pd.DataFrame, vectorizer: TfidfVectorizer = None
) -> Tuple[csr_matrix, TfidfVectorizer]:
    """
    Build complete feature matrix from raw DataFrame.

    This is a high-level function that:
    1. Extracts custom features (urgency, URLs, etc.)
    2. Creates TF-IDF features from text (word frequencies)
    3. Combines both into a single feature matrix

    Why combine TF-IDF and custom features?
    - TF-IDF captures word patterns the model learns from data
    - Custom features encode expert knowledge about phishing
    - Together they're more powerful than either alone
    """
    # Ensure we have clean_text column
    if "clean_text" not in df.columns:
        df = df.copy()
        df["clean_text"] = df["text"].apply(preprocess_text)

    # Fit a new vectorizer only when one wasn't supplied
    fit = vectorizer is None
    return create_feature_matrix(df, extract_custom_features(df), vectorizer, fit=fit)


def create_feature_matrix(
    df: pd.DataFrame,
    features_df: pd.DataFrame,
    vectorizer: TfidfVectorizer = None,
    fit: bool = True,
) -> Tuple[csr_matrix, TfidfVectorizer]:
    """Combine TF-IDF text features with extracted numeric features.

    Note: This is a lower-level function. Consider using build_feature_matrix() instead.
    """

    # Create or use existing vectorizer
    if vectorizer is None:
        vectorizer = TfidfVectorizer(max_features=1000, ngram_range=(1, 2), min_df=2, max_df=0.95)

    # Transform text
    if fit:
        tfidf_features = vectorizer.fit_transform(df["clean_text"])
    else:
        tfidf_features = vectorizer.transform(df["clean_text"])

    # Combine with numeric features
    numeric_features = features_df.values.astype(float)
    X_combined = hstack([tfidf_features, numeric_features]).tocsr()

    return X_combined, vectorizer


def train_classifier(X_train: csr_matrix, y_train: np.ndarray) -> RandomForestClassifier:
    """Train a Random Forest classifier."""
    model = RandomForestClassifier(
        n_estimators=150,
        max_depth=15,
        min_samples_split=5,
        min_samples_leaf=2,
        class_weight="balanced",
        random_state=42,
        n_jobs=-1,
    )

    model.fit(X_train, y_train)
    return model


# =============================================================================
# Task 5: Evaluate Model - SOLUTION
# =============================================================================


def evaluate_model(
    model_or_y_true,
    X_test_or_y_pred=None,
    y_test=None,
    feature_names: List[str] = None,
) -> dict:
    """Evaluate classifier performance.

    Supports two signatures:
    1. evaluate_model(y_true, y_pred) - Direct evaluation with labels and predictions
    2. evaluate_model(model, X_test, y_test, feature_names) - Model-based evaluation
    """

    # Determine which signature is being used
    model = None
    if hasattr(model_or_y_true, "predict"):
        # Signature 2: model, X_test, y_test, feature_names
        model = model_or_y_true
        X_test = X_test_or_y_pred
        y_true = y_test
        # Generate predictions
        y_pred = model.predict(X_test)
        y_proba = model.predict_proba(X_test)[:, 1] if hasattr(model, "predict_proba") else None
    else:
        # Signature 1: y_true, y_pred
        y_true = model_or_y_true
        y_pred = X_test_or_y_pred
        y_proba = None

    # Calculate metrics
    accuracy = accuracy_score(y_true, y_pred)

    print("\nClassification Report:")
    # Pass labels explicitly so a test set containing only one class
    # still produces a 2x2 matrix instead of crashing on cm[1, 1]
    print(
        classification_report(
            y_true, y_pred, labels=[0, 1], target_names=["Legitimate", "Phishing"], zero_division=0
        )
    )

    print("\nConfusion Matrix:")
    cm = confusion_matrix(y_true, y_pred, labels=[0, 1])
    print(f"  TN: {cm[0, 0]}  FP: {cm[0, 1]}")
    print(f"  FN: {cm[1, 0]}  TP: {cm[1, 1]}")

    # Feature importance (for numeric features only)
    if model is not None and hasattr(model, "feature_importances_") and feature_names:
        print("\nTop 10 Important Features:")
        importances = model.feature_importances_[-len(feature_names) :]  # noqa: E203 (black)
        indices = np.argsort(importances)[::-1][:10]
        for i, idx in enumerate(indices):
            if idx < len(feature_names):
                print(f"  {i + 1}. {feature_names[idx]}: {importances[idx]:.4f}")

    return {
        "accuracy": accuracy,
        "confusion_matrix": cm,
        "predictions": y_pred,
        "probabilities": y_proba,
    }


# =============================================================================
# Task 6: Prediction Function - SOLUTION
# =============================================================================


def predict_phishing(
    model: RandomForestClassifier, vectorizer: TfidfVectorizer, email_text: str
) -> Tuple[int, float]:
    """Predict if an email is phishing."""

    # Create single-row DataFrame
    df = pd.DataFrame({"text": [email_text]})

    # Preprocess
    df["clean_text"] = df["text"].apply(preprocess_text)

    # Extract features
    features_df = extract_custom_features(df)

    # Create feature matrix
    X, _ = create_feature_matrix(df, features_df, vectorizer=vectorizer, fit=False)

    # Predict
    prediction = model.predict(X)[0]
    probabilities = model.predict_proba(X)[0]
    # Look up the column for the predicted class rather than assuming
    # column index == label value
    class_index = list(model.classes_).index(prediction)
    confidence = probabilities[class_index]

    return int(prediction), float(confidence)


# =============================================================================
# Main Execution
# =============================================================================


def main():
    """Main execution flow."""
    print("=" * 60)
    print("Lab 10: Phishing Email Classifier - SOLUTION")
    print("=" * 60)

    # Create sample data if needed
    data_path = Path(__file__).parent.parent / "data" / "emails.csv"
    if not data_path.exists():
        create_sample_data(data_path)

    # Load and explore
    df = load_data(str(data_path))
    explore_data(df)

    # Preprocess
    df = preprocess_dataset(df)

    # Extract features
    features_df = extract_custom_features(df)
    print(f"\nExtracted {len(features_df.columns)} features")

    # Split data
    X_train_df, X_test_df, y_train, y_test = train_test_split(
        df, df["label"], test_size=0.2, random_state=42, stratify=df["label"]
    )

    features_train = features_df.loc[X_train_df.index]
    features_test = features_df.loc[X_test_df.index]

    # Create feature matrices
    X_train, vectorizer = create_feature_matrix(X_train_df, features_train, fit=True)
    X_test, _ = create_feature_matrix(X_test_df, features_test, vectorizer=vectorizer, fit=False)

    # Train
    model = train_classifier(X_train, y_train)
    print("\nModel trained!")

    # Evaluate
    feature_names = list(features_df.columns)
    evaluate_model(model, X_test, y_test, feature_names)

    # Test predictions
    print("\n" + "=" * 60)
    print("Testing on sample emails:")
    print("=" * 60)

    test_emails = [
        (
            "Dear valued customer, your account has been compromised. Click here immediately to verify: http://bit.ly/xyz123",
            1,
        ),
        (
            "Hi John, the meeting has been moved to 3pm tomorrow. See you there! - Sarah",
            0,
        ),
        (
            "URGENT: Your PayPal account will be suspended! Verify now: paypa1-secure.com/verify",
            1,
        ),
        ("The quarterly report is attached. Let me know if you have questions.", 0),
    ]

    correct = 0
    for email, expected in test_emails:
        pred, conf = predict_phishing(model, vectorizer, email)
        is_correct = pred == expected
        correct += is_correct
        status = "✓" if is_correct else "✗"
        print(f"\n{status} Email: {email[:50]}...")
        print(f"   Expected: {'PHISHING' if expected else 'LEGITIMATE'}")
        print(f"   Predicted: {'PHISHING' if pred else 'LEGITIMATE'} ({conf:.1%} confidence)")

    print(f"\nAccuracy on test emails: {correct}/{len(test_emails)}")


def create_sample_data(filepath: Path):
    """Create sample dataset."""
    filepath.parent.mkdir(parents=True, exist_ok=True)

    phishing = [
        "URGENT: Your account has been compromised! Click here immediately to secure: http://scam.com/verify",
        "Dear Customer, We detected unusual activity. Verify your password now: http://fake-bank.com",
        "You've won $1,000,000! Claim your prize by sending your bank details to claim@scam.com",
        "Your PayPal account will be suspended. Update billing info: http://paypa1.com/update",
        "ALERT: Unauthorized login detected! Confirm identity: http://security-check.com",
    ] * 40

    legitimate = [
        "Hi team, the meeting is scheduled for 3pm tomorrow. Please review the agenda attached.",
        "Thank you for your order. Your package will arrive in 3-5 business days.",
        "Here's the report you requested. Let me know if you have any questions.",
        "Reminder: Your subscription will renew next month. No action needed.",
        "Great catching up yesterday! Let's schedule lunch next week.",
    ] * 60

    df = pd.DataFrame(
        {
            "text": phishing + legitimate,
            "label": [1] * len(phishing) + [0] * len(legitimate),
        }
    )

    df = df.sample(frac=1, random_state=42).reset_index(drop=True)
    df.to_csv(filepath, index=False)


if __name__ == "__main__":
    main()
