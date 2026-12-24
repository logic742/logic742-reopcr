from concurrent.futures import ThreadPoolExecutor, as_completed
import requests
import streamlit as st
import subprocess
import time
st.image("photo.jpg", caption="Welcome To This Web")

st.write("Reacon Tools")

st.write("Show Firewall")
cmd_1 = st.text_input("Write command there : ", placeholder=" example: web.com", key="input_1")
if st.button("Run", key="btn_1"):
    oure = subprocess.getoutput(f" wafw00f --no-colors {cmd_1} ")
    st.write(oure)

st.write("Get Subdomains From Web ")
cmd_2 = st.text_input("Write command there : ", placeholder="example : website.com ", key="input_2")
if st.button("Run", key="btn_2"):
    oure = subprocess.getoutput(f"./subfinder -silent -d {cmd_2} ")
    st.write(oure)

st.write("Get Information of Web ")
cmd_3 = st.text_input("Write command there : ", placeholder="example : website.com ", key="input_3")
if st.button("Run", key="btn_3"):
    ure = subprocess.getoutput(f"whois {cmd_3} ")
    st.write(ure)

st.write("Show EXIF Informations From Picture")
cmd_4 = st.file_uploader("Write command there : ", type=["png", "jpg", "jpeg"], key="input_4")
if cmd_4 is not None:
    with open(cmd_4.name, "wb") as f:
        f.write(cmd_4.getbuffer())
    cure = subprocess.getoutput(f"exiftool {cmd_4.name} ")
    subprocess.getoutput(f"rm -rf {cmd_4.name}")
    st.write(cure)

HEADERS = {"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64)"}
TIMEOUT = (4, 8)  # (connect, read) seconds


def build_sites(username: str) -> dict[str, str]:
    return {
        "TikTok": f"https://www.tiktok.com/@{username}",
        "GitHub": f"https://github.com/{username}",
        "Reddit": f"https://www.reddit.com/user/{username}/about.json",
        "YouTube": f"https://www.youtube.com/@{username}",
        "Pinterest": f"https://www.pinterest.com/{username}/",
        "Vimeo": f"https://vimeo.com/{username}",
        "GitLab": f"https://gitlab.com/{username}",
        "Telegram": f"https://t.me/@{username}",
        "Twitch": f"https://www.twitch.tv/{username}",
        "SoundCloud": f"https://soundcloud.com/{username}",
    }


def check_site(site: str, url: str, username: str) -> str:
    last_exc = None
    for attempt in range(2):
        try:
            r = requests.get(url, headers=HEADERS, timeout=TIMEOUT, allow_redirects=True)
            text = r.text

            if site == "TikTok":
                found = '"statusCode":0' in text and r.status_code == 200
            elif site == "GitLab":
                found = r.status_code == 200 and "users/sign_in" not in r.url
            elif site == "Telegram":
                found = r.status_code == 200 and "tgme_page_extra" in text
            elif site == "Twitch":
                return f"[By-Logic742] {site}: {username} UNKNOWN (SPA/check manually)"
            else:
                found = r.status_code == 200

            if found:
                return f"[By-Logic742] {site}: {username} Found -> {url}"
            return f"[By-Logic742] {site}: {username} Not Found ({r.status_code})"
        except requests.exceptions.SSLError:
            return f"[By-Logic742] {site}: {username} Error (SSL/TLS)"
        except requests.exceptions.ProxyError:
            return f"[By-Logic742] {site}: {username} Error (Proxy)"
        except requests.RequestException as exc:
            last_exc = exc
            time.sleep(0.5 * (attempt + 1))

    return f"[By-Logic742] {site}: {username} Error ({type(last_exc).__name__})"


st.write("Sherlock Information for User Names")
cmd_5 = st.text_input("Write command there : ", placeholder="example : username ", key="input_5")

if st.button("Run", key="btn_5"):
    username = cmd_5.strip().lstrip("@")
    if not username:
        st.warning("Enter a username first.")
    else:
        sites = build_sites(username)
        with ThreadPoolExecutor(max_workers=6) as pool:
            futures = [pool.submit(check_site, site, url, username) for site, url in sites.items()]
            lines = [fut.result() for fut in as_completed(futures)]
        st.code("\n".join(lines))
