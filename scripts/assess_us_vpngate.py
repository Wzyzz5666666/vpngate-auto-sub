#!/usr/bin/env python3
"""US VPN Gate tunnel assessment. Treats public OVPN profiles as hostile input."""
import base64, csv, io, json, os, re, subprocess, tempfile, time, urllib.request, urllib.error, select, ipaddress
from datetime import datetime, timezone

API = "https://www.vpngate.net/api/iphone/"
# Only execution, filesystem, management and route-changing directives are stripped.
# TLS material (including inline tls-auth/tls-crypt) is preserved because VPN Gate
# profiles may require it for a valid handshake.
DANGEROUS = set("""script-security up down route-up route-pre-down ipchange learn-address plugin management client-connect client-disconnect auth-user-pass-verify tls-verify log log-append status writepid daemon user group chroot cd config ifconfig-up ifconfig-down route route-gateway redirect-gateway dhcp-option register-dns block-outside-windows block-outside-dns service setenv setenv-safe auth-user-pass askpass ca cert key pkcs12 secret extra-certs crl-verify dh""".split())
INLINE_BLOCKS = {"ca", "cert", "key", "tls-auth", "tls-crypt", "extra-certs"}

def fetch_rows():
    req=urllib.request.Request(API, headers={"User-Agent":"Mozilla/5.0 US-VPN-assessment"})
    with urllib.request.urlopen(req, timeout=30) as r: raw=r.read().decode("utf-8","replace")
    lines=[x[1:] if x.startswith("#") else x for x in raw.splitlines() if x and not x.startswith("*")]
    parsed=list(csv.DictReader(io.StringIO("\n".join(lines))))
    template=None; current=[]
    for row in parsed:
        try:
            cfg=base64.b64decode(row["OpenVPN_ConfigData_Base64"], validate=True).decode("utf-8","replace")
            if template is None:
                template=re.sub(r"(?mi)^\s*(remote|proto)\s+.*$", "", cfg).strip()+"\n"
            if row.get("CountryShort")!="US": continue
            if int(row.get("Speed","0"))<=0 or int(row.get("Score","0"))<=0: continue
            remote=re.search(r"^remote\s+(\S+)\s+(\d+)",cfg,re.M)
            proto=re.search(r"^proto\s+(\w+)",cfg,re.M)
            if not remote or (proto and proto.group(1).lower().startswith("udp")): continue
            current.append((int(row["Score"]),row,cfg))
        except Exception: continue
    historical=[]
    if template:
        url="https://raw.githubusercontent.com/onlyactions/vpngate-monitor/main/data/known_servers.json"
        try:
            rq=urllib.request.Request(url,headers={"User-Agent":"Mozilla/5.0 US-VPN-assessment"})
            with urllib.request.urlopen(rq,timeout=30) as r: registry=json.loads(r.read().decode("utf-8","replace"))
            cutoff=time.time()-30*86400
            for item in registry.values():
                try:
                    if item.get("CountryShort")!="US" or item.get("proto") not in ("tcp","tcp-client"): continue
                    ip=str(item.get("IP","")); ipaddress.ip_address(ip)
                    port=int(item.get("port",0))
                    seen=datetime.fromisoformat(item.get("last_seen","").replace("Z","+00:00")).timestamp()
                    if not 1<=port<=65535 or seen<cutoff: continue
                    row=dict(item); row["IP"]=ip; row["HostName"]=str(item.get("HostName","historic-us"))
                    row["Score"]=str(int(item.get("Score",0))); row["Speed"]=str(int(item.get("Speed",0)))
                    cfg="proto tcp-client\nremote %s %d\n"%(ip,port)+template
                    historical.append((int(row["Score"]),row,cfg))
                except Exception: continue
        except Exception as ex:
            print(json.dumps({"event":"historical_source_unavailable","reason":type(ex).__name__}),flush=True)
    merged={}
    for item in current+historical:
        ip=item[1].get("IP")
        if ip and (ip not in merged or item[0]>merged[ip][0]): merged[ip]=item
    out=sorted(merged.values(),key=lambda x:-x[0])
    print(json.dumps({"event":"candidate_sources","current_vpngate_us_tcp":len(current),"historical_monitor_us_tcp":len(historical),"unique_candidates":len(out)}),flush=True)
    return out

def sanitize(cfg):
    out=[]; block=False
    for line in cfg.splitlines():
        s=line.strip()
        if block:
            out.append(line)
            if s.startswith("</"): block=False
            continue
        if s.startswith("<") and not s.startswith("</"):
            tag=s[1:].split(">",1)[0].lower()
            if tag not in INLINE_BLOCKS: block=True; continue
            block=True; out.append(line); continue
        if not s or s.startswith(("#",";")): out.append(line); continue
        directive=s.split(None,1)[0].lstrip("-").lower()
        if directive in DANGEROUS or directive.startswith("management-"): continue
        # Never accept alternate config includes or external auth scripts.
        if directive in ("up-restart","down-pre","iproute"): continue
        out.append(line)
    return "\n".join(out)+"\n"

def run(cmd, timeout):
    return subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, timeout=timeout)

def assess(row, cfg, idx):
    host=row.get("HostName",""); ip=row.get("IP","")
    started=datetime.now(timezone.utc).isoformat()
    result={"time":started,"host":host,"listed_ip":ip,"score":int(row.get("Score","0")),"speed_kbps":int(row.get("Speed","0"))//1000}
    with tempfile.TemporaryDirectory(prefix="usvpn-") as d:
        conf=os.path.join(d,"node.ovpn"); auth=os.path.join(d,"auth.txt")
        with open(conf,"w") as f: f.write(sanitize(cfg))
        with open(auth,"w") as f: f.write("vpn\nvpn\n")
        os.chmod(conf,0o600); os.chmod(auth,0o600)
        proc=subprocess.Popen(["sudo","openvpn","--config",conf,"--auth-user-pass",auth,"--auth-retry","nointeract","--route-nopull","--script-security","0","--dev","tun0", "--verb","3"],stdout=subprocess.PIPE,stderr=subprocess.STDOUT,text=True,bufsize=1)
        lines=[]
        try:
            deadline=time.monotonic()+65
            while time.monotonic()<deadline and proc.poll() is None:
                ready,_,_=select.select([proc.stdout],[],[],1.0)
                if not ready:
                    continue
                line=proc.stdout.readline()
                if line:
                    lines.append(line[-500:])
                    if "Initialization Sequence Completed" in line: break
            if not any("Initialization Sequence Completed" in x for x in lines):
                result.update(tunnel=False,reason="no_initialization",log_tail="".join(lines)[-1200:])
                return result
            result["tunnel"]=True
            # Bind probes to tun0: no system default route is changed by this test.
            e=run(["curl","-4","-sS","--max-time","20","--interface","tun0","https://ipapi.co/json/"],25)
            try: geo=json.loads(e.stdout)
            except Exception: geo={}
            result["egress_ip"]=geo.get("ip")
            result["egress_country"]=geo.get("country_code")
            result["egress_asn"]=geo.get("asn")
            result["country_ok"]=geo.get("country_code")=="US"
            ping=run(["curl","-4","-sS","-o","/dev/null","-w","%{time_total}","--max-time","20","--interface","tun0","https://1.1.1.1/cdn-cgi/trace"],25)
            try: result["latency_ms"]=round(float(ping.stdout)*1000,1)
            except Exception: result["latency_ms"]=None
            speed=run(["curl","-4","-sS","-o","/dev/null","-w","%{speed_download}","--max-time","50","--interface","tun0","https://speed.cloudflare.com/__down?bytes=10000000"],55)
            try: result["speed_mbps"]=round(float(speed.stdout)*8/1_000_000,2)
            except Exception: result["speed_mbps"]=None
            result["full_tunnel_ok"]=bool(result["country_ok"] and result["egress_ip"])
            result["reason"]="ok" if result["full_tunnel_ok"] else "egress_not_verified_as_US"
            return result
        except Exception as ex:
            result.update(tunnel=False,reason=type(ex).__name__)
            return result
        finally:
            proc.terminate()
            try: proc.wait(timeout=5)
            except Exception: proc.kill()

def main():
    duration=int(os.environ.get("ASSESS_MINUTES","350"))*60
    interval=int(os.environ.get("SAMPLE_INTERVAL_SECONDS","900"))
    out=os.environ.get("ASSESS_OUTPUT","assessment.jsonl")
    start=time.monotonic(); rows=fetch_rows()
    print(json.dumps({"event":"candidate_snapshot","count":len(rows),"time":datetime.now(timezone.utc).isoformat(),"hosts":[x[1].get("HostName") for x in rows]}),flush=True)
    if not rows:
        with open(out,"a") as f: f.write(json.dumps({"time":datetime.now(timezone.utc).isoformat(),"error":"no_US_TCP_candidates"})+"\n")
    n=0
    while time.monotonic()-start<duration:
        if rows:
            score,row,cfg=rows[n%len(rows)]
            result=assess(row,cfg,n)
            with open(out,"a") as f: f.write(json.dumps(result)+"\n")
            print(json.dumps(result),flush=True)
            n+=1
        remain=duration-(time.monotonic()-start)
        if remain>0: time.sleep(min(interval,remain))
    print(json.dumps({"event":"segment_complete","samples":n}),flush=True)

if __name__=="__main__": main()
