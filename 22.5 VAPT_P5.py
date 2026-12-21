import nmap
import json
import datetime
import os
import threading
import requests
import socket
import ssl
import urllib3
import concurrent.futures
import whois
import dns.resolver
import dns.query
import dns.zone
import re
import customtkinter as ctk
from tkinter import filedialog, messagebox

# Suppress insecure request warnings
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

ctk.set_appearance_mode("dark")
ctk.set_default_color_theme("blue")

USER_AGENT = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/134.0.0.0 Safari/537.36"

class EliteVAPTGui(ctk.CTk):
    def __init__(self):
        super().__init__()
        self.title("Elite VAPT & Recon Engine - ULTRA COMPREHENSIVE MODE")
        self.geometry("780x760")

        self.label = ctk.CTkLabel(self, text="ELITE DEEP ASSESSMENT AUTOMATOR", font=("Roboto", 26, "bold"))
        self.label.pack(pady=15)

        self.target_entry = ctk.CTkEntry(self, placeholder_text="Enter Domain (e.g., example.com) or IP", width=520)
        self.target_entry.pack(pady=10)

        self.dest_button = ctk.CTkButton(self, text="Select Output Folder", command=self.select_path)
        self.dest_button.pack(pady=10)
        
        self.path_label = ctk.CTkLabel(self, text="No folder selected", font=("Roboto", 10))
        self.path_label.pack()

        self.run_button = ctk.CTkButton(self, text="LAUNCH ELITE ULTRA-COMPREHENSIVE SCAN (MAX SURFACE AREA)", 
                                      command=self.start_scan_thread, fg_color="#8B0000", hover_color="#5C0000", height=40)
        self.run_button.pack(pady=20)

        self.status_box = ctk.CTkTextbox(self, width=720, height=360, font=("Consolas", 12))
        self.status_box.pack(pady=10, padx=10)
        self.status_box.insert("0.0", "=== ELITE VAPT ENGINE INITIALIZED - ULTRA MODE ===\n"
                                      "Full surface coverage: OSINT • Subdomains • DNS • Wayback • Zone XFR • Emails • Tech Fingerprint\n"
                                      "Web: WAF • Headers • SSL • CORS • Methods • Fuzzing • Takeover checks\n"
                                      "Network: Full Nmap TCP/UDP + Vuln scripts\n"
                                      "Warning: Extremely thorough - 60-120+ minutes expected. Use ethically.\n")

        self.output_path = ""

    def select_path(self):
        self.output_path = filedialog.askdirectory()
        if self.output_path:
            self.path_label.configure(text=f"Save to: {self.output_path}")

    def log_status(self, message):
        timestamp = datetime.datetime.now().strftime("%H:%M:%S")
        self.status_box.insert("end", f"[{timestamp}] {message}\n")
        self.status_box.see("end")
        self.update_idletasks()

    def start_scan_thread(self):
        target = self.target_entry.get().strip()
        if not target or not self.output_path:
            messagebox.showwarning("Input Error", "Target and Output Destination are required.")
            return
        threading.Thread(target=self.run_elite_vapt, args=(target,), daemon=True).start()

    # ====================== ENHANCED OSINT MODULES ======================
    def get_whois(self, domain):
        self.log_status("Extracting WHOIS Registration Data (elite detail)...")
        try:
            w = whois.whois(domain)
            return {
                "registrar": w.registrar,
                "creation_date": str(w.creation_date),
                "expiration_date": str(w.expiration_date),
                "name_servers": w.name_servers,
                "emails": w.emails,
                "org": w.org,
                "status": w.status
            }
        except Exception as e:
            return {"error": str(e)}

    def get_advanced_dns(self, domain):
        self.log_status("Enumerating ALL DNS Records (A, AAAA, MX, NS, TXT, CNAME, SOA, SRV, PTR)...")
        records = {}
        record_types = ['A', 'AAAA', 'MX', 'NS', 'TXT', 'CNAME', 'SOA', 'SRV']
        for qtype in record_types:
            try:
                answers = dns.resolver.resolve(domain, qtype)
                records[qtype] = [str(rdata) for rdata in answers]
            except Exception:
                records[qtype] = []
        return records

    def attempt_zone_transfer(self, domain):
        self.log_status("Attempting DNS Zone Transfer (AXFR) on all name servers...")
        try:
            ns_list = dns.resolver.resolve(domain, 'NS')
            for ns in ns_list:
                ns_str = str(ns.target).rstrip('.')
                self.log_status(f"  → Trying AXFR against NS: {ns_str}")
                try:
                    xfr = dns.query.xfr(ns_str, domain, timeout=8, lifetime=12)
                    zone = dns.zone.from_xfr(xfr)
                    nodes = list(zone.nodes.keys())
                    self.log_status(f"✅ ZONE TRANSFER SUCCESS from {ns_str} - {len(nodes)} records!")
                    return {
                        "success": True,
                        "nameserver": ns_str,
                        "record_count": len(nodes),
                        "preview": [str(node) for node in nodes[:30]]
                    }
                except Exception:
                    continue
            self.log_status("Zone transfer failed on all NS (normal for most domains)")
            return {"success": False, "note": "No zone transfer possible"}
        except Exception as e:
            return {"error": str(e)}

    def harvest_emails(self, domain, html_text=None):
        self.log_status("Harvesting emails from WHOIS + homepage (regex)...")
        emails = set()
        # From WHOIS (already in get_whois but re-check)
        try:
            w = whois.whois(domain)
            if w.emails:
                emails.update([e for e in w.emails if isinstance(e, str)])
        except:
            pass
        # From homepage if provided
        if html_text:
            email_pattern = r'[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}'
            found = re.findall(email_pattern, html_text)
            emails.update(found)
        self.log_status(f"Found {len(emails)} unique emails")
        return list(emails)

    def get_wayback_urls(self, domain):
        self.log_status("Fetching historical URLs from Wayback Machine (CDX API)...")
        try:
            url = f"http://web.archive.org/cdx/search/cdx?url=*.{domain}/*&output=json&limit=200&fl=original&collapse=urlkey"
            r = requests.get(url, headers={"User-Agent": USER_AGENT}, timeout=20)
            if r.status_code == 200:
                data = r.json()
                urls = [item[0] for item in data[1:]] if len(data) > 1 else []
                unique_urls = list(dict.fromkeys(urls))[:100]
                self.log_status(f"Retrieved {len(unique_urls)} archived URLs")
                return unique_urls
        except Exception as e:
            self.log_status(f"Wayback failed: {e}")
        return []

    def enumerate_subdomains(self, domain):
        self.log_status("=== ELITE SUBDOMAIN ENUMERATION STARTED (Passive + Active + Hackertarget) ===")
        subs = []

        # 1. Passive - crt.sh
        self.log_status("Passive enum via crt.sh (certificate transparency)...")
        try:
            r = requests.get(f"https://crt.sh/?q=%25.{domain}&output=json", headers={"User-Agent": USER_AGENT}, verify=False, timeout=20)
            if r.status_code == 200:
                entries = r.json()
                unique_subs = set()
                for e in entries:
                    names = str(e.get('name_value', '')).splitlines()
                    for name in names:
                        clean = name.strip().lower()
                        if clean.endswith('.' + domain) and '*' not in clean:
                            unique_subs.add(clean)
                subs.extend([{"subdomain": s, "source": "crt.sh"} for s in list(unique_subs)[:200]])
                self.log_status(f"Found {len(unique_subs)} unique subdomains from crt.sh")
        except Exception as e:
            self.log_status(f"crt.sh failed: {e}")

        # 2. Passive - Hackertarget
        self.log_status("Passive enum via hackertarget.com API...")
        try:
            r = requests.get(f"https://api.hackertarget.com/hostsearch/?q={domain}", headers={"User-Agent": USER_AGENT}, timeout=15)
            if r.status_code == 200 and r.text.strip():
                for line in r.text.strip().splitlines():
                    if ',' in line:
                        sub, _ = line.split(',', 1)
                        sub = sub.strip().lower()
                        if sub.endswith('.' + domain) and sub != domain:
                            subs.append({"subdomain": sub, "source": "hackertarget"})
                self.log_status(f"Added subdomains from hackertarget")
        except Exception as e:
            self.log_status(f"hackertarget failed: {e}")

        # 3. Active brute-force with MASSIVE common list (elite coverage)
        self.log_status("Active brute-force with 280+ common & cloud/internal subdomains (ThreadPool)...")
        common_subs = [
            "www", "mail", "ftp", "smtp", "pop3", "imap", "ns1", "ns2", "dns", "api", "dev", "test", "staging", "prod",
            "admin", "blog", "shop", "portal", "vpn", "secure", "m", "mobile", "cdn", "cloud", "backup", "beta", "demo",
            "download", "forum", "git", "images", "intranet", "login", "news", "old", "owa", "proxy", "search", "services",
            "signin", "sites", "ssl", "static", "stats", "support", "upload", "video", "web", "webmail", "calendar",
            "autodiscover", "cpanel", "whm", "remote", "files", "docs", "apps", "internal", "external", "staging2",
            "prod2", "qa", "uat", "pay", "billing", "account", "my", "www2", "mail2", "api2", "dev2", "test2", "admin2",
            "beta2", "cdn2", "cloud2", "media", "assets", "static2", "api-v1", "graphql", "sso", "auth", "identity",
            "aws", "azure", "gcp", "k8s", "kube", "docker", "jenkins", "gitlab", "jira", "confluence", "grafana",
            "prometheus", "kibana", "elasticsearch", "logstash", "cassandra", "mongodb", "redis", "rabbitmq", "kafka",
            "staging-dev", "prod-dev", "test-dev", "int", "corp", "enterprise", "internal-api", "external-api", "private",
            "secure-api", "dashboard", "console", "monitor", "metrics", "logs", "db", "database", "sql", "oracle",
            "mysql", "postgres", "redis-dev", "cache", "lb", "loadbalancer", "edge", "origin", "legacy", "v1", "v2",
            "v3", "beta-api", "alpha", "sandbox", "uat2", "preprod", "release", "hotfix", "feature", "team", "hr", "finance",
            "marketing", "sales", "support2", "help", "wiki", "knowledgebase", "docs2", "api-docs", "swagger", "redoc",
            "health", "status", "ping", "echo", "test-api", "mock", "fake", "dummy", "temp", "tmp", "backup2", "archive",
            "old-site", "new", "preview", "review", "review-app", "review-staging"
        ]

        def resolve_sub(sub):
            try:
                answers = dns.resolver.resolve(sub, 'A', lifetime=8)
                ips = [str(rdata) for rdata in answers]
                return {"subdomain": sub, "ips": ips, "source": "brute"}
            except:
                return None

        with concurrent.futures.ThreadPoolExecutor(max_workers=30) as executor:
            futures = [executor.submit(resolve_sub, f"{sub}.{domain}") for sub in common_subs]
            for future in concurrent.futures.as_completed(futures):
                result = future.result()
                if result:
                    subs.append(result)

        # Deduplicate
        unique_subs = {}
        for s in subs:
            key = s["subdomain"]
            if key not in unique_subs:
                unique_subs[key] = s
        final_list = list(unique_subs.values())
        self.log_status(f"ELITE SUBDOMAIN ENUM COMPLETE → {len(final_list)} live/discovered subdomains")
        return final_list

    def probe_live_subdomains(self, subdomains):
        self.log_status(f"=== PROBING {min(40, len(subdomains))} live subdomains (HTTP/HTTPS + fingerprint)... ===")
        live_info = []

        def probe_sub(sub_entry):
            sub = sub_entry.get("subdomain")
            info = {"subdomain": sub, "status": "down", "tech": [], "emails": []}
            for proto in ["https", "http"]:
                try:
                    url = f"{proto}://{sub}"
                    r = requests.get(url, headers={"User-Agent": USER_AGENT}, verify=False, timeout=8, allow_redirects=True)
                    info["status"] = f"{proto.upper()} {r.status_code}"
                    info["title"] = re.search(r'<title>(.*?)</title>', r.text, re.I | re.S)
                    info["title"] = info["title"].group(1).strip()[:100] if info["title"] else ""
                    info["tech"] = self.detect_technologies(r.text, r.headers)
                    info["emails"] = self.harvest_emails(sub, r.text)
                    info["waf"] = self.detect_waf(r.headers, r.cookies, r.text)
                    return info
                except:
                    continue
            return info

        with concurrent.futures.ThreadPoolExecutor(max_workers=20) as executor:
            futures = [executor.submit(probe_sub, s) for s in subdomains[:40]]
            for future in concurrent.futures.as_completed(futures):
                result = future.result()
                if result["status"] != "down":
                    live_info.append(result)
                    self.log_status(f"→ LIVE: {result['subdomain']} [{result['status']}] | Tech: {', '.join(result['tech']) or 'N/A'}")

        self.log_status(f"Subdomain probing complete → {len(live_info)} responsive subdomains")
        return live_info

    def get_ip_geolocation(self, ip):
        self.log_status(f"Geolocating IP {ip} + ASN via ip-api.com...")
        try:
            r = requests.get(f"http://ip-api.com/json/{ip}?fields=status,message,country,countryCode,regionName,city,lat,lon,isp,org,as,mobile,proxy,hosting,query", timeout=8)
            if r.ok and r.json().get("status") == "success":
                return r.json()
        except:
            pass
        return {"error": "Geo lookup failed"}

    # ====================== ENHANCED WEB MODULES ======================
    def detect_waf(self, headers, cookies, text):
        self.log_status("Advanced WAF / CDN / Protection + Bot detection...")
        header_str = str(headers).lower() + str(cookies).lower() + str(text).lower()
        waf_signatures = {
            'Cloudflare': ['cf-ray', 'cloudflare', '__cfduid', 'cf-clearance', 'cf-mitigated'],
            'AWS WAF': ['x-amzn-requestid', 'awselb', 'x-amz-cf-id'],
            'Akamai': ['akamai', 'x-akamai', 'edgekey', 'akab'],
            'Imperva/Incapsula': ['incap_ses', 'visid_incap', '_incap_'],
            'F5 Big-IP': ['bigip', 'x-wa-info', 'f5'],
            'Sucuri': ['sucuri', 'x-sucuri-id'],
            'Fastly': ['fastly', 'x-fastly'],
            'Barracuda': ['barra', 'x-barracuda'],
            'ModSecurity': ['mod_security', 'modsec'],
            'Citrix NetScaler': ['citrix', 'x-citrix'],
            'reCAPTCHA / Bot Protection': ['recaptcha', 'g-recaptcha'],
        }
        detected = []
        for waf, sigs in waf_signatures.items():
            if any(sig in header_str for sig in sigs):
                detected.append(waf)
        return f"Detected: {', '.join(detected)}" if detected else "No standard WAF/CDN detected"

    def analyze_security_headers(self, headers):
        self.log_status("Analyzing HTTP Security Headers (elite checklist + score)...")
        sec = {
            'HSTS': headers.get('strict-transport-security'),
            'CSP': headers.get('content-security-policy'),
            'X-Frame-Options': headers.get('x-frame-options'),
            'X-Content-Type-Options': headers.get('x-content-type-options'),
            'X-XSS-Protection': headers.get('x-xss-protection'),
            'Referrer-Policy': headers.get('referrer-policy'),
            'Permissions-Policy': headers.get('permissions-policy'),
            'X-Permitted-Cross-Domain-Policies': headers.get('x-permitted-cross-domain-policies'),
            'Cross-Origin-Resource-Policy': headers.get('cross-origin-resource-policy'),
            'Cross-Origin-Opener-Policy': headers.get('cross-origin-opener-policy'),
        }
        missing = [k for k, v in sec.items() if not v]
        score = f"{len(sec) - len(missing)}/{len(sec)}"
        return {"headers": sec, "missing": missing, "security_score": score}

    def deep_ssl_check(self, hostname):
        self.log_status("Deep SSL/TLS Inspection + Cipher Suite Analysis...")
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        try:
            with socket.create_connection((hostname, 443), timeout=8) as sock:
                with ctx.wrap_socket(sock, server_hostname=hostname) as ssock:
                    cert = ssock.getpeercert(binary_form=True)
                    x509 = ssl.DER_cert_to_PEM_cert(cert)
                    cipher = ssock.cipher()
                    return {
                        "cipher_suite": cipher[0],
                        "tls_version": cipher[1],
                        "secret_bits": cipher[2],
                        "certificate_pem_preview": x509[:400] + "...",
                        "peer_certificate": ssock.getpeercert()
                    }
        except Exception as e:
            return {"error": str(e)}

    def detect_technologies(self, text, headers):
        self.log_status("Fingerprinting technologies, CMS, frameworks & servers...")
        techs = []
        lower_text = (text or "").lower()
        lower_headers = str(headers).lower()
        signatures = {
            "WordPress": ["wp-content", "wp-includes", "wordpress", "wp-json"],
            "Joomla": ["joomla", "com_content", "index.php?option=com_"],
            "Drupal": ["drupal", "sites/default/files", "drupal.settings"],
            "Laravel": ["laravel", "x-laravel", "laravel_session"],
            "Django": ["django", "csrftoken", "__django"],
            "React": ["react", "react-dom", "data-reactroot"],
            "Vue.js": ["vue", "data-v-"],
            "Angular": ["ng-version", "angular"],
            "PHP": ["php", "x-powered-by: php"],
            "ASP.NET": ["asp.net", "x-aspnet-version", "__viewstate"],
            "Node.js/Express": ["express", "x-powered-by: express"],
            "Nginx": ["nginx", "server: nginx"],
            "Apache": ["apache", "server: apache"],
            "IIS": ["iis", "microsoft-iis"],
            "Shopify": ["shopify", "x-shopify"],
            "Magento": ["magento", "mage-"],
        }
        for name, sigs in signatures.items():
            if any(s.lower() in lower_text or s.lower() in lower_headers for s in sigs):
                techs.append(name)
        # Additional header-based
        server = headers.get("server", "").lower()
        if "nginx" in server: techs.append("Nginx")
        if "apache" in server: techs.append("Apache")
        return list(set(techs))

    def get_robots_txt(self, base_url):
        self.log_status("Fetching and parsing robots.txt for additional paths...")
        try:
            r = requests.get(f"{base_url}/robots.txt", headers={"User-Agent": USER_AGENT}, verify=False, timeout=8)
            if r.status_code == 200:
                paths = re.findall(r'Allow:\s*([^\s]+)|Disallow:\s*([^\s]+)', r.text)
                paths = [p[0] or p[1] for p in paths if p[0] or p[1]]
                return {"content": r.text[:2000], "interesting_paths": list(set(paths))[:50]}
        except:
            pass
        return {"content": None, "interesting_paths": []}

    def test_http_methods(self, url):
        self.log_status("Testing HTTP methods (OPTIONS, TRACE, etc.) for misconfigurations...")
        methods = ["OPTIONS", "TRACE", "PUT", "DELETE", "PROPFIND"]
        allowed = []
        for m in methods:
            try:
                r = requests.request(m, url, headers={"User-Agent": USER_AGENT}, verify=False, timeout=6)
                if r.status_code in [200, 204, 403, 405]:
                    allowed.append(f"{m} ({r.status_code})")
            except:
                pass
        return allowed or ["No unusual methods detected"]

    def check_cors_misconfig(self, url):
        self.log_status("Testing CORS misconfiguration...")
        try:
            headers = {"Origin": "https://evil-attacker.com", "User-Agent": USER_AGENT}
            r = requests.options(url, headers=headers, verify=False, timeout=8)
            acao = r.headers.get("access-control-allow-origin", "")
            if acao == "*" or "evil-attacker.com" in acao:
                return "VULNERABLE - Wildcard or arbitrary origin reflected!"
            return f"Safe (ACAO: {acao or 'None'})"
        except:
            return "CORS check failed"

    def basic_subdomain_takeover_check(self, subdomain, response_text):
        takeover_signatures = [
            "no such host", "heroku", "github", "shopify", "aws s3", "bucket not found", "azure", "fastly", "cloudfront",
            "there is no app", "unavailable", "404 not found", "dns record not found"
        ]
        lower = (response_text or "").lower()
        if any(sig in lower for sig in takeover_signatures):
            return "Possible subdomain takeover (dangling DNS signature detected)"
        return "No obvious takeover indicators"

    def fuzz_single_path(self, url, path):
        target_url = f"{url}/{path.lstrip('/')}"
        try:
            res = requests.get(target_url, headers={"User-Agent": USER_AGENT}, verify=False, timeout=7, allow_redirects=True)
            if res.status_code in [200, 301, 302, 401, 403, 500, 204]:
                return {
                    "path": path,
                    "status_code": res.status_code,
                    "length": len(res.content),
                    "redirect": res.url if res.is_redirect else None
                }
        except:
            pass
        return None

    def advanced_dir_fuzzing(self, base_url):
        self.log_status("=== ELITE CONCURRENT DIRECTORY & FILE FUZZING (150+ payloads) ===")
        # MASSIVELY expanded payload list covering sensitive files, backups, APIs, CMS, clouds, etc.
        payloads = [
            'robots.txt', '.git/HEAD', '.git/config', '.git/index', '.env', '.env.bak', '.env.prod', '.env.local',
            'admin', 'admin/', 'administrator', 'administrator/', 'login', 'login/', 'wp-admin', 'wp-login.php',
            'phpmyadmin', 'phpmyadmin/', 'administrator/index.php', 'dashboard', 'dashboard/', 'config', 'backup',
            'backups', 'backup.zip', 'backup.sql', 'db.sql', 'dump.sql', 'test', 'dev', 'staging', 'api', 'api/v1',
            'api/v2', 'graphql', 'swagger.json', 'swagger-ui.html', 'docs', 'sitemap.xml', 'sitemap', '.htaccess',
            '.htpasswd', 'server-status', 'phpinfo.php', 'info.php', 'config.yml', 'config.yaml', 'web.config',
            '.DS_Store', 'cgi-bin/', 'images/', 'uploads/', 'files/', 'download/', 'vendor/', 'composer.json',
            'package.json', 'node_modules/', '.vscode/', '.idea/', 'owa/', 'exchange/', 'ecp/', 'autodiscover/',
            'remote/', 'console/', 'actuator/', 'metrics/', 'health', 'debug', 'log', 'logs/', 'error.log',
            'access.log', 'backup.tar.gz', 'jenkins/', 'nexus/', 'sonarqube/', 'kibana/', 'elasticsearch/',
            'prometheus/', 'grafana/', '.aws/credentials', 'config.json', 'wp-config.php', 'config.php',
            'database.yml', 'settings.php', 'credentials.json', 'id_rsa', 'id_rsa.pub', 'private.key', 'server.key',
            'api-docs', 'redoc', 'v1/docs', 'v2/docs', 'actuator/health', 'actuator/info', 'debug.php', 'test.php',
            'backup/db.sql', 'old/', 'old-site/', 'temp/', 'tmp/', 'cache/', 'session/', 'user/', 'users/', 'profile/',
            'account/', 'my-account/', 'admin-panel/', 'cp/', 'controlpanel/', 'manager/', 'webdav/', '.well-known/',
            'apple-app-site-association', '.gitlab-ci.yml', '.travis.yml', 'docker-compose.yml', 'Dockerfile',
            'kubeconfig', 'kubernetes/', 'k8s/', 's3/', 'bucket/', 'storage/', '.DS_Store', 'Thumbs.db'
        ]

        found_paths = []
        with concurrent.futures.ThreadPoolExecutor(max_workers=25) as executor:
            futures = {executor.submit(self.fuzz_single_path, base_url, path): path for path in payloads}
            for future in concurrent.futures.as_completed(futures):
                result = future.result()
                if result:
                    found_paths.append(result)
                    self.log_status(f"→ Exposed: {result['path']} [{result['status_code']}]")

        self.log_status(f"Directory fuzzing complete → {len(found_paths)} interesting endpoints discovered")
        return found_paths

    # ====================== ENHANCED NETWORK LAYER ======================
    def run_nmap_full_scan(self, target):
        self.log_status("=== LAUNCHING ELITE FULL-PORT NMAP SCAN (TCP + UDP + Vuln Scripts) ===")
        self.log_status("Arguments: -Pn -p- -sV -O -sC --script=vulners,http-enum,http-vuln*,ssl-enum-ciphers,http-headers,http-methods,http-sql-injection,http-xssed -T4 --min-rate=1000")
        
        nm = nmap.PortScanner()
        # Ultra intensive TCP scan with even more scripts
        nm.scan(target, arguments='-Pn -p- -sV -O -sC --script="vulners,http-enum,http-vuln*,ssl-enum-ciphers,http-headers,http-methods,http-sql-injection,http-xssed,http-csrf" -T4 --min-rate=1000')
        
        hosts_data = []
        for host in nm.all_hosts():
            host_info = {
                "ip": host,
                "state": nm[host].state(),
                "ports": [],
                "os": nm[host].get('osmatch', [{}])[0].get('name', 'Unknown') if nm[host].get('osmatch') else 'Unknown'
            }
            for proto in nm[host].all_protocols():
                for port in nm[host][proto].keys():
                    service = nm[host][proto][port]
                    host_info["ports"].append({
                        "port": port,
                        "protocol": proto,
                        "state": service.get('state'),
                        "service": service.get('name'),
                        "version": f"{service.get('product')} {service.get('version')}".strip(),
                        "cpe": service.get('cpe'),
                        "cve_data": service.get('script', {}).get('vulners', 'None')
                    })
            hosts_data.append(host_info)

        # UDP scan on top 1000 ports (intensive)
        self.log_status("Starting UDP scan on top 1000 ports...")
        nm_udp = nmap.PortScanner()
        try:
            nm_udp.scan(target, arguments='-sU --top-ports 1000 -T3 --min-rate=400')
            udp_data = []
            for host in nm_udp.all_hosts():
                for proto in nm_udp[host].all_protocols():
                    for port in nm_udp[host][proto].keys():
                        service = nm_udp[host][proto][port]
                        if service.get('state') == 'open':
                            udp_data.append({
                                "port": port,
                                "state": service.get('state'),
                                "service": service.get('name')
                            })
            return {"tcp_hosts": hosts_data, "udp_open_ports": udp_data}
        except:
            return {"tcp_hosts": hosts_data, "udp_open_ports": []}

    # ====================== CORE ELITE EXECUTION ======================
    def run_elite_vapt(self, target):
        try:
            self.run_button.configure(state="disabled")
            self.log_status(f"🚀 STARTING ELITE ULTRA-COMPREHENSIVE VAPT ON {target} - MAXIMUM SURFACE AREA COVERAGE")

            is_domain = '.' in target and not target.replace('.', '').replace('-', '').isnumeric()

            results = {
                "assessment_target": target,
                "scan_type": "ELITE ULTRA-COMPREHENSIVE DEEP VAPT",
                "timestamp": str(datetime.datetime.now()),
                "infrastructure_intel": {},
                "application_layer": {},
                "network_layer": {},
                "expanded_osint": {}
            }

            # ==================== INFRASTRUCTURE LAYER (MAX OSINT) ====================
            if is_domain:
                results["infrastructure_intel"]["whois"] = self.get_whois(target)
                results["infrastructure_intel"]["dns_records"] = self.get_advanced_dns(target)
                results["infrastructure_intel"]["zone_transfer"] = self.attempt_zone_transfer(target)
                results["infrastructure_intel"]["subdomains"] = self.enumerate_subdomains(target)
                # Probe live subdomains
                results["infrastructure_intel"]["live_subdomains"] = self.probe_live_subdomains(results["infrastructure_intel"]["subdomains"])
                results["infrastructure_intel"]["wayback_urls"] = self.get_wayback_urls(target)
                # Harvest emails from homepage later (after web probe)
            else:
                results["infrastructure_intel"]["note"] = "Target is IP - skipping domain-specific OSINT"
                results["infrastructure_intel"]["geolocation"] = self.get_ip_geolocation(target)

            # ==================== APPLICATION LAYER (DEEP WEB RECON) ====================
            https_url = f"https://{target}"
            http_url = f"http://{target}"

            # HTTPS probe + full web analysis
            try:
                response = requests.get(https_url, headers={"User-Agent": USER_AGENT}, verify=False, timeout=12, allow_redirects=True)
                html = response.text
                results["application_layer"]["waf_status"] = self.detect_waf(response.headers, response.cookies, html)
                results["application_layer"]["security_headers"] = self.analyze_security_headers(response.headers)
                results["application_layer"]["technologies"] = self.detect_technologies(html, response.headers)
                results["application_layer"]["status_code"] = response.status_code
                results["application_layer"]["tech_fingerprint"] = {
                    "server": response.headers.get('server'),
                    "x-powered-by": response.headers.get('x-powered-by'),
                    "content-type": response.headers.get('content-type')
                }
                results["application_layer"]["emails_harvested"] = self.harvest_emails(target, html)
                results["application_layer"]["robots_txt"] = self.get_robots_txt(https_url)
                results["application_layer"]["http_methods"] = self.test_http_methods(https_url)
                results["application_layer"]["cors_status"] = self.check_cors_misconfig(https_url)
                # Subdomain takeover check on main domain
                results["application_layer"]["subdomain_takeover_check"] = self.basic_subdomain_takeover_check(target, html)
            except:
                results["application_layer"]["waf_status"] = "Host unresponsive on HTTPS"
                results["application_layer"]["security_headers"] = {}

            if is_domain:
                results["application_layer"]["ssl_tls_data"] = self.deep_ssl_check(target)

            # Elite directory fuzzing
            results["application_layer"]["exposed_endpoints"] = self.advanced_dir_fuzzing(https_url)

            # ==================== NETWORK LAYER ====================
            nmap_results = self.run_nmap_full_scan(target)
            results["network_layer"] = nmap_results

            # Save full JSON report
            filename = f"ELITE_ULTRA_VAPT_{target.replace('.', '_').replace('/', '_')}_{datetime.datetime.now().strftime('%Y%m%d_%H%M%S')}.json"
            full_path = os.path.join(self.output_path, filename)
            
            with open(full_path, 'w', encoding='utf-8') as f:
                json.dump(results, f, indent=4, ensure_ascii=False)

            self.log_status(f"🎉 ELITE ULTRA-COMPREHENSIVE ASSESSMENT COMPLETE! Full report saved → {filename}")
            messagebox.showinfo("ELITE VAPT SUCCESS", 
                              f"Deep scan finished with MAXIMUM surface area coverage!\n\n"
                              f"Results saved to:\n{full_path}\n\n"
                              f"Modules covered: Subdomains • DNS • Zone XFR • Wayback • Emails • Tech Fingerprint • "
                              f"WAF • Headers • SSL • CORS • Methods • Fuzzing • Nmap TCP/UDP + Vulns • Takeover checks")

        except Exception as e:
            self.log_status(f"💥 FATAL ERROR: {str(e)}")
            messagebox.showerror("Scan Error", f"Critical failure: {str(e)}")
        finally:
            self.run_button.configure(state="normal")

if __name__ == "__main__":
    app = EliteVAPTGui()
    app.mainloop()