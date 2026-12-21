import json
from fpdf import FPDF
import io
from fastapi.responses import StreamingResponse
import os
from fastapi import BackgroundTasks
import requests
from contextlib import asynccontextmanager
from fastapi import FastAPI, HTTPException
from fastapi.staticfiles import StaticFiles
from fastapi.responses import FileResponse, PlainTextResponse
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field

from provider_manager import list_providers, get_provider_status
from ai_engine import local_analyze
from ai_provider import analyze_with_api, get_ai_client
from intelligence import analyze_program
from database import initialize_database, get_connection

@asynccontextmanager
async def lifespan(app: FastAPI):
    initialize_database()
    yield

app = FastAPI(
    title="Rondapps",
    description="Hybrid AI Bug Bounty Assistant",
    version="0.2.0",
    lifespan=lifespan
)

# --- CORS MIDDLEWARE (Agar Next.js bisa akses API) ---
app.add_middleware(
    CORSMiddleware,
    allow_origins=[
    "http://localhost:3000", "http://127.0.0.1:3000",
    "http://localhost:3001", "http://127.0.0.1:3001",
    "http://192.168.43.39:3001"
],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# --- MODELS ---
class ProgramInput(BaseModel):
    name: str = Field(min_length=1, max_length=200)
    platform: str = Field(default="Unknown", max_length=100)
    policy_url: str | None = None
    in_scope: list[str] = []
    out_scope: list[str] = []
    authorization_confirmed: bool = False

class StatusUpdate(BaseModel):
    status: str

class ChatInput(BaseModel):
    message: str

class EvidenceInput(BaseModel):
    evidence_type: str
    content: str

class ScanJobInput(BaseModel):
    program_id: int
    scan_type: str

# --- ROUTES: BASIC & PROGRAMS ---
@app.get("/")
def home():
    return {"name": "Rondapps", "version": "0.2.0", "status": "online"}

@app.get("/health")
def health():
    return {"status": "healthy"}

@app.post("/api/v1/programs")
def create_program(program: ProgramInput):
    with get_connection() as conn:
        cursor = conn.execute(
            """
            INSERT INTO programs (name, platform, policy_url, in_scope, out_scope, authorization_confirmed)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (program.name, program.platform, program.policy_url, json.dumps(program.in_scope), json.dumps(program.out_scope), int(program.authorization_confirmed))
        )
        program_id = cursor.lastrowid
        conn.commit()
    return {"message": "Program saved", "program_id": program_id, "review_status": "pending_review"}

@app.get("/api/v1/programs")
def list_programs():
    with get_connection() as conn:
        rows = conn.execute("SELECT * FROM programs ORDER BY id DESC").fetchall()
    results = []
    for row in rows:
        item = dict(row)
        item["in_scope"] = json.loads(item["in_scope"])
        item["out_scope"] = json.loads(item["out_scope"])
        results.append(item)
    return {"total": len(results), "programs": results}

@app.get("/api/v1/programs/{program_id}")
def get_program(program_id: int):
    with get_connection() as conn:
        row = conn.execute("SELECT * FROM programs WHERE id = ?", (program_id,)).fetchone()
    if row is None:
        raise HTTPException(404, "Program not found")
    result = dict(row)
    result["in_scope"] = json.loads(result["in_scope"])
    result["out_scope"] = json.loads(result["out_scope"])
    return result

@app.get("/api/v1/programs/{program_id}/intelligence")
def program_intelligence(program_id: int):
    with get_connection() as conn:
        row = conn.execute("SELECT * FROM programs WHERE id = ?", (program_id,)).fetchone()
    if row is None:
        raise HTTPException(404, "Program not found")
    return analyze_program(dict(row))

# --- ROUTES: AI & SCANS ---
@app.get("/api/v1/ai/analyze/{program_id}")
def ai_analyze(program_id: int):
    with get_connection() as conn:
        row = conn.execute("SELECT * FROM programs WHERE id = ?", (program_id,)).fetchone()
    if row is None:
        raise HTTPException(404, "Program not found")
    return local_analyze(dict(row))

@app.post("/api/v1/ai/external/{program_id}")
def ai_external_analyze(program_id: int):
    with get_connection() as conn:
        row = conn.execute("SELECT * FROM programs WHERE id = ?", (program_id,)).fetchone()
    if row is None:
        raise HTTPException(404, "Program not found")
    program = dict(row)
    if not program.get("authorization_confirmed"):
        raise HTTPException(403, "Program authorization is not confirmed")
    try:
        local_result = local_analyze(program)
        result = analyze_with_api(program=program, local_result=local_result)
        return {"status": "success", "program_id": program_id, "result": result, "human_verification_required": True}
    except ValueError as exc:
        raise HTTPException(503, detail=str(exc))
    except Exception:
        raise HTTPException(502, detail="External AI provider request failed")

@app.get("/api/v1/ai/providers")
def ai_providers():
    return {"providers": list_providers()}

@app.get("/api/v1/ai/provider/status")
def ai_provider_status():
    return get_provider_status()

def perform_scan(program_id: int, scan_job_id: int):
    import time
    import subprocess
    from bs4 import BeautifulSoup
    from urllib.parse import urljoin, urlparse
    
    def add_log(message: str):
        with get_connection() as conn:
            conn.execute("INSERT INTO scan_logs (scan_job_id, message) VALUES (?, ?)", (scan_job_id, message))
            conn.commit()

    def crawl_website(base_url, max_depth=1, max_pages=5):
        visited = set()
        urls_to_visit = [(base_url, 0)]
        while urls_to_visit and len(visited) < max_pages:
            current_url, depth = urls_to_visit.pop(0)
            if current_url in visited or depth > max_depth:
                continue
            visited.add(current_url)
            try:
                res = requests.get(current_url, timeout=5, headers={'User-Agent': 'Mozilla/5.0'})
                soup = BeautifulSoup(res.text, 'html.parser')
                for a_tag in soup.find_all('a', href=True):
                    link = urljoin(current_url, a_tag['href'])
                    if urlparse(link).netloc == urlparse(base_url).netloc and link not in visited:
                        urls_to_visit.append((link, depth + 1))
            except Exception:
                pass
        return list(visited)

    with get_connection() as conn:
        prog = conn.execute("SELECT * FROM programs WHERE id = ?", (program_id,)).fetchone()
        if not prog: return
        scopes = json.loads(prog['in_scope'])
        
        try:
            client = get_ai_client()
        except Exception:
            add_log("[X] ERROR: API Key AI tidak valid.")
            conn.execute("UPDATE scan_jobs SET status = 'failed' WHERE id = ?", (scan_job_id,))
            conn.commit()
            return

        for scope in scopes:
            base_url = scope.rstrip('/')
            parsed_url = urlparse(base_url)
            domain = parsed_url.hostname or parsed_url.netloc or base_url
            
            add_log(f"[*] Memulai Agent untuk target: {base_url}")
            
            # ==========================================
            # FASE 1: C++ PORT SCANNER
            # ==========================================
            add_log(f"[*] Menjalankan C++ Port Scanner pada {domain}...")
            try:
                port_res = subprocess.run(["./tools/port_scanner", domain], capture_output=True, text=True, timeout=60)
                open_ports = [p for p in port_res.stdout.strip().split('\n') if p]
                if open_ports:
                    add_log(f"[!] ⚡ Port Scanner (C++) menemukan port terbuka: {', '.join(open_ports)}")
                else:
                    add_log(f"[-] Port Scanner (C++) tidak menemukan port standar.")
            except Exception as e:
                add_log(f"[X] Gagal menjalankan C++ Port Scanner: {str(e)}")

            # ==========================================
            # FASE 2: C++ SUBDOMAIN ENUMERATOR
            # ==========================================
            add_log(f"[*] FASE 2: Subdomain Enumeration via crt.sh (Mencari ekosistem domain)...")
            all_targets = [base_url]
            try:
                sub_res = subprocess.run(["./tools/subdomain_enum", domain], capture_output=True, text=True, timeout=60)
                subdomains = list(set(sub_res.stdout.strip().split('\n')))
                subdomains = [s for s in subdomains if s]
                
                if subdomains:
                    add_log(f"[!] ⚡ Subdomain Enum menemukan {len(subdomains)} subdomain unik:")
                    for sub in subdomains[:15]:
                        add_log(f"  [+] https://{sub}")
                    # Tambahkan subdomain ke target scan
                    for sub in subdomains[:10]:
                        all_targets.append(f"https://{sub}")
                else:
                    add_log(f"[-] Tidak ada subdomain yang ditemukan.")
            except Exception as e:
                add_log(f"[X] Gagal menjalankan Subdomain Enum: {str(e)}")

            # ==========================================
            # FASE 3: WEB CRAWLER (SEMUA TARGET)
            # ==========================================
            add_log(f"[*] FASE 3: Web Crawler pada {len(all_targets)} target (domain utama + subdomain)...")
            all_visited_urls = []
            for target in all_targets:
                urls = crawl_website(target)
                all_visited_urls.extend(urls)
            add_log(f"[+] Crawler selesai. Total {len(all_visited_urls)} URL dipetakan dari seluruh ekosistem.")

            # ==========================================
            # FASE 4: C++ DEEP RECON (DOMAIN UTAMA)
            # ==========================================
            add_log(f"[*] FASE 4: Menjalankan C++ Deep Recon (Mencari file backup & folder tersembunyi)...")
            discovered_paths = []
            try:
                recon_res = subprocess.run(
                    ["./tools/deep_recon", base_url, "tools/deep_wordlist.txt"],
                    capture_output=True, text=True, timeout=300
                )
                for line in recon_res.stdout.strip().split('\n'):
                    if "[FOUND]" in line:
                        add_log(f"[+] 🔍 {line}")
                        parts = line.split(" ")
                        if len(parts) >= 4:
                            discovered_paths.append(parts[3])
                    elif "[*]" in line:
                        add_log(line)
                
                if discovered_paths:
                    add_log(f"[!] ⚡ Deep Recon menemukan {len(discovered_paths)} path tersembunyi!")
            except Exception as e:
                add_log(f"[X] Gagal menjalankan Deep Recon: {str(e)}")

            # ==========================================
            # FASE 5: C++ WEB FUZZER (SEMUA TARGET + PATH TEMUAN)
            # ==========================================
            add_log("[*] FASE 5: C++ Web Fuzzer (Menembak semua vektor di seluruh ekosistem)...")
            
            urls_to_fuzz = list(set([base_url] + discovered_paths + all_visited_urls[:5]))
            add_log(f"[*] Total {len(urls_to_fuzz)} URL akan ditembak dengan 14 vektor...")
            
            try:
                for target_url in urls_to_fuzz:
                    add_log(f"[*] Menembak: {target_url}")
                    fuzz_res = subprocess.run(
                        ["./tools/cpp_web_fuzzer", target_url],
                        capture_output=True, text=True, timeout=120
                    )
                    
                    for line in fuzz_res.stdout.strip().split('\n'):
                        if "[VULN]" in line:
                            add_log(f"[!] 🚨 {line}")
                            parts = line.split(" | ")
                            vuln_type = parts[0].replace("[VULN] ", "")
                            param = parts[1].replace("Param: ", "")
                            full_url = parts[2].replace("URL: ", "")
                            desc = parts[3] if len(parts) > 3 else "Vulnerable"
                            
                            conn.execute(
                                """INSERT INTO findings (program_id, title, severity, description, verification_status) 
                                   VALUES (?, ?, ?, ?, 'unverified')""",
                                (program_id, f"C++ Found: {vuln_type} at {param}", "High" if vuln_type == "XSS" else "Critical", f"{desc}. URL: {full_url}")
                            )
                            conn.commit()
                            
            except Exception as e:
                add_log(f"[X] Gagal menjalankan C++ Web Fuzzer: {str(e)}")
                
        add_log("[*] Pemindaian selesai. Semua ekosistem telah digali.")
        conn.execute("UPDATE scan_jobs SET status = 'completed', completed_at = CURRENT_TIMESTAMP WHERE id = ?", (scan_job_id,))
        conn.commit()
# --- ROUTES: FINDINGS & REPORTS ---
# Endpoint untuk Next.js Dashboard
@app.get("/api/v1/findings")
def get_all_findings():
    with get_connection() as conn:
        rows = conn.execute("SELECT * FROM findings ORDER BY id DESC").fetchall()
    return {"total": len(rows), "findings": [dict(r) for r in rows]}

@app.get("/api/v1/findings/{program_id}")
def get_findings(program_id: int):
    with get_connection() as conn:
        rows = conn.execute("SELECT * FROM findings WHERE program_id = ? ORDER BY id DESC", (program_id,)).fetchall()
    return {"total": len(rows), "findings": [dict(r) for r in rows]}

@app.post("/api/v1/findings/{finding_id}/analyze")
def analyze_finding_with_ai(finding_id: int):
    with get_connection() as conn:
        finding = conn.execute("SELECT * FROM findings WHERE id = ?", (finding_id,)).fetchone()
        if not finding:
            raise HTTPException(404, "Finding not found")
        prompt = f"""
        Anda adalah pakar keamanan siber. Analisis temuan kerentanan berikut:
        - Judul: {finding['title']}
        - Deskripsi: {finding['description']}
        - Severity awal: {finding['severity']}
        Berikan output HANYA dalam format JSON murni (tanpa markdown) dengan kunci:
        1. "cvss_score" (float, misal 6.1)
        2. "impact" (penjelasan dampak serangan)
        3. "remediation" (cara memperbaikinya)
        4. "is_false_positive" (boolean)
        """
        try:
            client = get_ai_client()
            response = client.chat.completions.create(
                model=os.getenv("AI_MODEL", ""),
                messages=[{"role": "user", "content": prompt}],
                temperature=0.2
            )
            raw_content = response.choices[0].message.content.strip()
            if raw_content.startswith("```json"): raw_content = raw_content[7:-3].strip()
            elif raw_content.startswith("```"): raw_content = raw_content[3:-3].strip()
            ai_result = json.loads(raw_content)
            
            new_desc = f"{finding['description']}\n\n[AI Impact]: {ai_result.get('impact', '-')}\n[AI Remediation]: {ai_result.get('remediation', '-')}"
            conn.execute(
                "UPDATE findings SET cvss_score = ?, description = ?, verification_status = 'analyzed_by_rondapps' WHERE id = ?",
                (float(ai_result.get('cvss_score', 0.0)), new_desc, finding_id)
            )
            conn.commit()
            return {"message": "Analisis AI selesai", "finding_id": finding_id, "ai_analysis": ai_result}
        except Exception as e:
            raise HTTPException(500, f"Gagal memanggil AI: {str(e)}")

@app.get("/api/v1/findings/{finding_id}/report", response_class=PlainTextResponse)
def generate_report(finding_id: int):
    with get_connection() as conn:
        finding = conn.execute("SELECT * FROM findings WHERE id = ?", (finding_id,)).fetchone()
        if not finding:
            raise HTTPException(404, "Finding not found")
        evidences = conn.execute("SELECT * FROM evidence WHERE finding_id = ?", (finding_id,)).fetchall()

    report = f"# Bug Bounty Report\n\n## {finding['title']}\n\n"
    report += f"- **Severity:** {finding['severity']}\n- **CVSS Score:** {finding['cvss_score']}\n- **Status:** {finding['verification_status']}\n\n"
    report += f"### Description & Impact\n{finding['description']}\n\n"
    if evidences:
        report += f"### Evidence / Proof of Concept\n"
        for ev in evidences:
            report += f"**Type:** {ev['evidence_type']}\n```\n{ev['content']}\n```\n\n"
    report += f"---\n*Report generated by Rondapps*"
    return report

@app.get("/api/v1/settings")
def get_settings():
    api_key = os.getenv("AI_API_KEY", "")
    masked_key = f"{api_key[:5]}...{api_key[-5:]}" if len(api_key) > 10 else ("***" if api_key else "")
    return {
        "provider": os.getenv("AI_PROVIDER", "openai_compatible"),
        "api_key": masked_key,
        "api_key_set": bool(api_key),
        "model": os.getenv("AI_MODEL", ""),
        "base_url": os.getenv("AI_BASE_URL", "")
    }

@app.post("/api/v1/settings")
def update_settings(settings: dict):
    new_api_key = settings.get('api_key', '')
    if '...' in new_api_key or new_api_key == '':
        current_key = os.getenv("AI_API_KEY", "")
        if current_key:
            new_api_key = current_key

    with open(".env", "w") as f:
        f.write(f"AI_PROVIDER={settings.get('provider', '')}\n")
        f.write(f"AI_API_KEY={new_api_key}\n")
        f.write(f"AI_MODEL={settings.get('model', '')}\n")
        f.write(f"AI_BASE_URL={settings.get('base_url', '')}\n")
    
    from dotenv import load_dotenv
    load_dotenv(override=True)
    
    return {"status": "success"}

@app.post("/api/v1/ai/chat")
def chat_with_ai(chat: ChatInput):
    try:
        client = get_ai_client()
        response = client.chat.completions.create(
            model=os.getenv("AI_MODEL", ""),
            messages=[
                {"role": "system", "content": "You are Rondapps, an expert cybersecurity and bug bounty assistant. Provide concise, actionable answers."},
                {"role": "user", "content": chat.message}
            ],
            temperature=0.7
        )
        return {"reply": response.choices[0].message.content}
    except Exception as e:
        raise HTTPException(500, f"AI Error: {str(e)}")

@app.put("/api/v1/findings/{finding_id}/status")
def update_finding_status(finding_id: int, data: StatusUpdate):
    with get_connection() as conn:
        conn.execute(
            "UPDATE findings SET verification_status = ? WHERE id = ?", 
            (data.status, finding_id)
        )
        conn.commit()
    return {"message": "Status updated successfully"}

@app.delete("/api/v1/findings/{finding_id}")
def delete_finding(finding_id: int):
    with get_connection() as conn:
        conn.execute("DELETE FROM evidence WHERE finding_id = ?", (finding_id,))
        conn.execute("DELETE FROM findings WHERE id = ?", (finding_id,))
        conn.commit()
    return {"message": "Finding deleted"}

class EvidenceInput(BaseModel):
    evidence_type: str
    content: str

@app.get("/api/v1/findings/{finding_id}")
def get_finding(finding_id: int):
    with get_connection() as conn:
        row = conn.execute("SELECT * FROM findings WHERE id = ?", (finding_id,)).fetchone()
        if not row:
            raise HTTPException(404, "Finding not found")
    return dict(row)

@app.get("/api/v1/findings/{finding_id}/evidence")
def get_evidences(finding_id: int):
    with get_connection() as conn:
        rows = conn.execute("SELECT * FROM evidence WHERE finding_id = ?", (finding_id,)).fetchall()
    return {"total": len(rows), "evidences": [dict(r) for r in rows]}

@app.post("/api/v1/findings/{finding_id}/evidence")
def add_evidence(finding_id: int, data: EvidenceInput):
    with get_connection() as conn:
        conn.execute(
            "INSERT INTO evidence (finding_id, evidence_type, content) VALUES (?, ?, ?)",
            (finding_id, data.evidence_type, data.content)
        )
        conn.commit()
    return {"message": "Evidence added"}

@app.get("/api/v1/programs/{program_id}/scans")
def get_program_scans(program_id: int):
    with get_connection() as conn:
        rows = conn.execute("SELECT * FROM scan_jobs WHERE program_id = ? ORDER BY id DESC", (program_id,)).fetchall()
    return {"total": len(rows), "scans": [dict(r) for r in rows]}

@app.get("/api/v1/findings/{finding_id}/pdf")
def generate_pdf(finding_id: int):
    with get_connection() as conn:
        finding = conn.execute("SELECT * FROM findings WHERE id = ?", (finding_id,)).fetchone()
        if not finding:
            raise HTTPException(404, "Finding not found")
    
    pdf = FPDF()
    pdf.add_page()
    pdf.set_font("Helvetica", size=16, style='B')
    pdf.cell(200, 10, txt="Rondapps - Bug Bounty Report", ln=True, align='C')
    pdf.ln(10)
    
    pdf.set_font("Helvetica", size=12, style='B')
    pdf.cell(200, 10, txt=f"Title: {finding['title']}", ln=True)
    pdf.set_font("Helvetica", size=11)
    pdf.cell(200, 10, txt=f"Severity: {finding['severity']}", ln=True)
    pdf.cell(200, 10, txt=f"CVSS Score: {finding['cvss_score']}", ln=True)
    pdf.cell(200, 10, txt=f"Status: {finding['verification_status']}", ln=True)
    pdf.ln(5)
    
    pdf.set_font("Helvetica", size=10)
    desc = str(finding['description']).encode('latin-1', 'replace').decode('latin-1')
    pdf.multi_cell(0, 8, txt=f"Description & Impact:\n{desc}")
    
    pdf_output = pdf.output(dest='S').encode('latin-1')
    return StreamingResponse(
        io.BytesIO(pdf_output), 
        media_type="application/pdf", 
        headers={"Content-Disposition": f"attachment; filename=Rondapps_Report_{finding_id}.pdf"}
    )

@app.delete("/api/v1/scans/{scan_id}")
def delete_scan(scan_id: int):
    with get_connection() as conn:
        conn.execute("DELETE FROM scan_results WHERE scan_job_id = ?", (scan_id,))
        conn.execute("DELETE FROM scan_jobs WHERE id = ?", (scan_id,))
        conn.commit()
    return {"message": "Scan deleted"}

@app.get("/api/v1/scans/{scan_id}/logs")
def get_scan_logs(scan_id: int):
    with get_connection() as conn:
        rows = conn.execute("SELECT message, created_at FROM scan_logs WHERE scan_job_id = ? ORDER BY id ASC", (scan_id,)).fetchall()
    return {"logs": [dict(r) for r in rows]}

@app.get("/api/v1/scans/{scan_id}/traffic")
def get_http_traffic(scan_id: int):
    with get_connection() as conn:
        rows = conn.execute("SELECT * FROM http_traffic WHERE scan_job_id = ? ORDER BY id ASC", (scan_id,)).fetchall()
    return {"traffic": [dict(r) for r in rows]}

@app.post("/api/v1/scans/start")
def start_scan(job: ScanJobInput, background_tasks: BackgroundTasks):
    with get_connection() as conn:
        prog = conn.execute("SELECT * FROM programs WHERE id = ?", (job.program_id,)).fetchone()
        if not prog:
            raise HTTPException(404, "Program not found")
        if not prog["authorization_confirmed"]:
            raise HTTPException(403, "Program must be authorized before scanning")
            
        cursor = conn.execute(
            "INSERT INTO scan_jobs (program_id, scan_type, status) VALUES (?, ?, 'running')", 
            (job.program_id, job.scan_type)
        )
        job_id = cursor.lastrowid
        conn.commit()
        
    background_tasks.add_task(perform_scan, job.program_id, job_id)
    return {"message": "Scan berjalan di background", "scan_job_id": job_id, "status": "running"}

import subprocess

@app.get("/api/v1/tools/fast-scan")
def run_fast_scan(target_ip: str):
    try:
        # Memanggil binary C++ dari Python
        result = subprocess.run(
            ["./tools/fast_scanner", target_ip], 
            capture_output=True, 
            text=True, 
            timeout=30
        )
        
        open_ports = result.stdout.strip().split('\n')
        open_ports = [p for p in open_ports if p] # Bersihkan output kosong
        
        return {
            "target": target_ip,
            "open_ports": open_ports,
            "total_open": len(open_ports)
        }
    except subprocess.TimeoutExpired:
        raise HTTPException(408, "Scan timeout")
    except Exception as e:
        raise HTTPException(500, f"Error C++ execution: {str(e)}")

@app.get("/api/v1/tools/fast-fuzz")
def run_cpp_fuzzer(target_url: str):
    try:
        # Menjalankan binary C++
        result = subprocess.run(
            ["./tools/fast_fuzzer", target_url, "tools/wordlist.txt"], 
            capture_output=True, 
            text=True, 
            timeout=30
        )
        return {
            "target": target_url,
            "results": result.stdout
        }
    except subprocess.TimeoutExpired:
        raise HTTPException(408, "Waktu fuzzing habis (Timeout)")
    except Exception as e:
        raise HTTPException(500, f"Gagal menjalankan C++: {str(e)}")

@app.get("/api/v1/tools/port-scan")
def run_port_scanner(target_ip: str):
    try:
        # Menjalankan binary C++
        result = subprocess.run(
            ["./tools/port_scanner", target_ip], 
            capture_output=True, 
            text=True, 
            timeout=60 # Port scan 1000 port butuh waktu maksimal 60 detik
        )
        
        open_ports = result.stdout.strip().split('\n')
        open_ports = [int(p) for p in open_ports if p]
        
        return {
            "target": target_ip,
            "open_ports": open_ports,
            "total_open": len(open_ports)
        }
    except subprocess.TimeoutExpired:
        raise HTTPException(408, "Scan port timeout")
    except Exception as e:
        raise HTTPException(500, f"Error C++ Port Scanner: {str(e)}")

app.mount("/static", StaticFiles(directory="static"), name="static")

@app.get("/api/v1/scans")
def get_scan_jobs():
    with get_connection() as conn:
        rows = conn.execute("SELECT * FROM scan_jobs ORDER BY id DESC").fetchall()
    return {"total": len(rows), "scans": [dict(r) for r in rows]}

@app.get("/dashboard", include_in_schema=False)
def dashboard():
    return FileResponse("static/index.html")
