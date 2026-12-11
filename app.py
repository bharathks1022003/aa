"""CloudGuard CSPM HTML frontend launcher.

The visual application lives in index.html and uses its own browser
localStorage database. This small Streamlit entrypoint keeps the existing
local run command working while displaying that exact HTML application.
"""

from pathlib import Path

import streamlit as st
import streamlit.components.v1 as components


HTML_PATH = Path(__file__).with_name("index.html")


st.set_page_config(
    page_title="CloudGuard CSPM",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="collapsed",
)


def main() -> None:
    if not HTML_PATH.exists():
        st.error(f"Frontend file not found: {HTML_PATH}")
        st.stop()

    html = HTML_PATH.read_text(encoding="utf-8")
    components.html(html, height=1000, scrolling=True)


if __name__ == "__main__":
    main()
