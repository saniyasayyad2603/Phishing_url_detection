import streamlit as st
import pandas as pd
import joblib
import re
import ipaddress

from urllib.parse import urlparse

st.set_page_config(
    page_title="Phishing URL Detection",
    page_icon="🛡️"
)

st.title("🛡️ Phishing URL Detection")
if "history" not in st.session_state:
    st.session_state.history = []
st.subheader("AI-Based Phishing Detection System")

# Load trained Random Forest model
saved_model = joblib.load("phishing_model.pkl")
model = saved_model["model"]
FEATURES = saved_model["features"]

# URL feature extraction
def extract_features(url):

    parsed = urlparse(url)
    domain = parsed.hostname or ""
    parts = domain.split(".")
    tld = parts[-1] if len(parts) > 1 else ""

    try:
        ipaddress.ip_address(domain)
        is_ip = 1
    except ValueError:
        is_ip = 0

    special_count = sum(not c.isalnum() for c in url)
    digits = sum(c.isdigit() for c in url)
    letters = sum(c.isalpha() for c in url)
    obfuscated = len(re.findall(r"%[0-9a-fA-F]{2}", url))

    return {
        "URLLength": len(url),
        "DomainLength": len(domain),
        "IsDomainIP": is_ip,
        "TLDLength": len(tld),
        "NoOfSubDomain": max(len(parts) - 2, 0),
        "HasObfuscation": int(obfuscated > 0),
        "NoOfObfuscatedChar": obfuscated,
        "ObfuscationRatio": obfuscated / max(len(url), 1),
        "NoOfLettersInURL": letters,
        "LetterRatioInURL": letters / max(len(url), 1),
        "NoOfDegitsInURL": digits,
        "DegitRatioInURL": digits / max(len(url), 1),
        "NoOfEqualsInURL": url.count("="),
        "NoOfQMarkInURL": url.count("?"),
        "NoOfAmpersandInURL": url.count("&"),
        "NoOfOtherSpecialCharsInURL": special_count,
        "SpacialCharRatioInURL": special_count / max(len(url), 1),
        "IsHTTPS": int(parsed.scheme == "https")
    }

# URL input
url = st.text_input(
    "Enter Website URL",
    placeholder="https://example.com"
)

if st.button("Analyze URL"):

    if not url.strip():
        st.warning("Please enter a URL.")

    else:
        parsed = urlparse(url.strip())

        if (
            parsed.scheme not in ["http", "https"]
            or not parsed.hostname
        ):
            +error("Invalid URL format!")

        else:
            st.subheader("Extracted URL Features")

            feature_values = extract_features(url.strip())

            for name, value in feature_values.items():
                st.write(f"**{name}:** {value}")

            # Prepare model input
            input_data = pd.DataFrame(
                [[feature_values[name] for name in FEATURES]],
                columns=FEATURES
            )

            # Random Forest prediction
            prediction = model.predict(input_data)[0]
            probabilities = model.predict_proba(input_data)[0]

phishing_index = list(model.classes_).index(0)
phishing_probability = probabilities[phishing_index]

legitimate_index = list(model.classes_).index(1)
legitimate_probability = probabilities[legitimate_index]

result = "Phishing" if prediction == 0 else "Legitimate"

st.session_state.history.append({
    "URL": url,
    "Prediction": result,
    "Phishing Risk": f"{phishing_probability * 100:.2f}%"
})
probabilities = model.predict_proba(input_data)[0]

phishing_index = list(model.classes_).index(0)
phishing_probability = probabilities[phishing_index]

legitimate_index = list(model.classes_).index(1)
legitimate_probability = probabilities[legitimate_index]

col1, col2 = st.columns(2)

with col1:
    st.metric(
        "Phishing Probability",
        f"{phishing_probability * 100:.2f}%"
    )

with col2:
    st.metric(
        "Legitimate Probability",
        f"{legitimate_probability * 100:.2f}%"
    )

    st.progress(float(phishing_probability))

    if prediction == 0:
        st.error("⚠️ Warning: This URL is Phishing!")
    else:
        st.success("✅ This URL is Legitimate!")

    st.info(
        "Prediction generated using the Random Forest model. "
        "This result is not a guarantee of website safety."
    )
 
st.subheader("📊 Prediction History")
if st.session_state.history:
    if st.button("🗑️ Clear History"):
        st.session_state.history = []
        st.rerun()

if st.session_state.history:
    history_df = pd.DataFrame(st.session_state.history)
    st.dataframe(history_df, use_container_width=True)    
else: 
 st.info("No prediction history available yet.")           
st.divider()

st.caption(
    "MSc Research Project | Mathematical Modelling "
    "and Machine Learning Approach for Phishing URL Detection"
)

