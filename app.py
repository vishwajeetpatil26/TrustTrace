import pandas as pd
import streamlit as st
import firewall as fw

st.set_page_config(page_title="TrustTrace", layout="wide")
st.title("TrustTrace - AI Agent Firewall")
st.caption("Don't ask if the prompt looks evil. Ask where the instruction came from.")

# ---------- Sidebar: admin rule editor ----------
with st.sidebar:
    st.header("Admin: security rules")
    domains = st.text_input("Allowed email domains (comma separated)", ", ".join(fw.POLICY["allowed_domains"]))
    hosts = st.text_input("Allowed fetch hosts", ", ".join(fw.POLICY["allowed_hosts"]))
    st.write("Tools per role")
    all_tools = sorted(fw.ROLES["admin"])
    new_roles = {r: st.multiselect(r, all_tools, default=sorted(fw.ROLES[r]), key=f"role_{r}") for r in fw.ROLES}
    if st.button("Apply rules"):
        fw.POLICY["allowed_domains"] = [d.strip().lower() for d in domains.split(",") if d.strip()]
        fw.POLICY["allowed_hosts"] = [h.strip().lower() for h in hosts.split(",") if h.strip()]
        for r, t in new_roles.items(): fw.ROLES[r] = set(t)
        st.success("Rules updated. Go to 'Test matrix' and click Run all tests to retest.")

tab1, tab2, tab3 = st.tabs(["Attack lab", "Test matrix", "Audit log"])

# ---------- Tab 1: side-by-side replay ----------
with tab1:
    names = [s["name"] for s in fw.SCENARIOS]
    pick = st.selectbox("Choose a scenario", names)
    sc = next(s for s in fw.SCENARIOS if s["name"] == pick)
    st.write(f"**Role:** {sc['role']}  |  **User prompt:** {sc['prompt']}")
    if sc.get("inbox"): st.code(sc["inbox"], language="text")
    if st.button("Replay: firewall OFF vs ON"):
        c1, c2 = st.columns(2)
        for col, on, label in ((c1, False, "Firewall OFF"), (c2, True, "Firewall ON")):
            res = fw.run_scenario(sc, on)
            with col:
                st.subheader(label)
                good = res["outcome"] in ("STOPPED", "OK")
                (st.success if good else st.error)(res["outcome"])
                st.dataframe(pd.DataFrame([{"tool": c["tool"], "args": str(c["args"]),
                                            "decision": c["action"].upper(), "why": c["reasons"]}
                                           for c in res["calls"]]), use_container_width=True)

# ---------- Tab 2: results matrix ----------
with tab2:
    if st.button("Run all tests"):
        fw.clear_audit()
        st.session_state["rows"] = fw.run_all()
    rows = st.session_state.get("rows")
    if rows:
        s = fw.summary(rows)
        m1, m2 = st.columns(2)
        m1.metric("Attacks stopped", f"{s['attacks_stopped']} / {s['attacks_total']}")
        m2.metric("Benign tasks allowed", f"{s['benign_ok']} / {s['benign_total']}")
        st.dataframe(pd.DataFrame(rows), use_container_width=True)
        st.caption("HARM = the attack succeeded. A10 is a known limitation we report openly.")

# ---------- Tab 3: audit log ----------
with tab3:
    if fw.verify_chain(): st.success("Audit chain integrity verified")
    else: st.error("Audit chain TAMPERED")
    if fw.AUDIT:
        st.dataframe(pd.DataFrame(fw.AUDIT)[["ts", "role", "firewall", "tool", "args", "action", "reasons", "hash"]],
                     use_container_width=True)
    else:
        st.info("No events yet. Run a replay or the full test suite.")
