import json
import streamlit as st
from detector import train_model, analyze_email

st.set_page_config(page_title='PhishSentinel AI', page_icon='🛡️', layout='wide')

@st.cache_resource
def model():
    return train_model()

st.title('🛡️ PhishSentinel AI')
st.caption('Cyber AI Hackathon 2026 • Detect → Explain → Respond')
st.info('Educational prototype using a small synthetic training dataset. Scores are not validated security probabilities. URLs and attachments are never opened.')
with st.sidebar:
    st.header('About')
    st.write('TF-IDF + Logistic Regression + explainable rule-based indicators')
    st.write('Local analysis only. No external API calls.')
    st.write('Use synthetic or redacted emails, especially on public deployments.')
    st.write('Recommendations do not automatically block or quarantine mail.')
if 'history' not in st.session_state:
    st.session_state.history = []
if st.button('Load synthetic suspicious example'):
    st.session_state.subject = 'Account security notice'
    st.session_state.body = 'Urgent: verify your account immediately. Your account will be suspended. Do not share your password. Example indicator: http://192.0.2.1/example'
    st.session_state.sender = 'security@example.invalid'
if st.button('Load legitimate example'):
    st.session_state.subject = 'Library hours'
    st.session_state.body = 'The university library will be open from 9 AM to 5 PM this week. Thank you.'
    st.session_state.sender = 'library@example.edu'
with st.form('email_form'):
    subject = st.text_input('Subject', key='subject')
    sender = st.text_input('Sender address (optional)', key='sender')
    body = st.text_area('Email body', height=200, key='body')
    attachments = st.text_input('Attachment filenames (optional, comma separated)')
    submitted = st.form_submit_button('Analyze email', type='primary')
if submitted:
    if not (subject.strip() or body.strip()):
        st.warning('Please enter the email subject or body.')
    else:
        result = analyze_email(model(), subject, body, sender, attachments)
        st.session_state.result = result
        st.session_state.history.append({k: result[k] for k in ('risk_score', 'verdict', 'recommended_action')})
if 'result' in st.session_state:
    r = st.session_state.result
    a, b, c = st.columns(3)
    a.metric('Risk score', f"{r['risk_score']}/100")
    b.metric('Risk level', r['verdict'])
    c.metric('Detected URLs', r['url_count'])
    st.progress(r['risk_score'] / 100)
    st.subheader('Recommended action: ' + r['recommended_action'])
    st.write(f"Text model estimate: {r['model_probability']:.0%} | Rule score: {r['heuristic_score']}/100")
    st.subheader('Explainable indicators')
    if r['signals']:
        st.dataframe(r['signals'], use_container_width=True, hide_index=True)
    else:
        st.write('No configured rule indicators found. This does not prove safety.')
    st.download_button('Download JSON report', json.dumps(r, indent=2), 'phishing_report.json', 'application/json')
if st.session_state.history:
    st.subheader('Session history')
    st.dataframe(st.session_state.history, use_container_width=True, hide_index=True)
    if st.button('Clear results and history'):
        st.session_state.history = []
        st.session_state.pop('result', None)
        st.rerun()
