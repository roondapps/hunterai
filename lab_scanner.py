import requests
from database import get_connection

def test_xss_lab(target_url):
    """
    Simulasi scanner XSS sederhana.
    HANYA GUNAKAN PADA LAB LOKAL SEPERTI DVWA / PORTSWIGGER.
    """
    payload = "<script>alert('XSS')</script>"
    # Contoh parameter yang sering rentan (sesuaikan dengan lab Anda)
    params = {"q": payload} 
    
    try:
        # Peringatan: Dalam praktik nyata, pastikan Anda punya izin!
        response = requests.get(target_url, params=params, timeout=5)
        
        # Logika sederhana: jika payload muncul mentah di HTML, anggap vulnerable
        if payload in response.text:
            return {
                "vulnerable": True,
                "payload": payload,
                "evidence": f"Payload terpantul di response. URL: {response.url}"
            }
        return {"vulnerable": False}
    except Exception as e:
        return {"vulnerable": False, "error": str(e)}

def save_finding_to_db(program_id, scan_type, title, evidence_content):
    """Menyimpan hasil ke database"""
    with get_connection() as conn:
        # 1. Buat Scan Job
        cursor = conn.execute(
            "INSERT INTO scan_jobs (program_id, scan_type, status) VALUES (?, ?, 'completed')",
            (program_id, scan_type)
        )
        job_id = cursor.lastrowid
        
        # 2. Simpan Raw Result
        cursor = conn.execute(
            "INSERT INTO scan_results (scan_job_id, raw_output) VALUES (?, ?)",
            (job_id, "Simulated scan output")
        )
        result_id = cursor.lastrowid
        
        # 3. Simpan Finding
        cursor = conn.execute(
            """INSERT INTO findings 
               (program_id, scan_result_id, title, severity, description) 
               VALUES (?, ?, ?, ?, ?)""",
            (program_id, result_id, title, "Medium", "Ditemukan kerentanan pada parameter input.")
        )
        finding_id = cursor.lastrowid
        
        # 4. Simpan Evidence
        conn.execute(
            "INSERT INTO evidence (finding_id, evidence_type, content) VALUES (?, ?, ?)",
            (finding_id, "request_response", evidence_content)
        )
        
        conn.commit()
        return finding_id

# --- CARA PENGGUNAAN ---
# --- CARA PENGGUNAAN ---
if __name__ == "__main__":
    print("Simulasi Scanner Lab Dimulai...")
    
    # Ganti dengan ID program web Widia Utama Anda
    program_id_target = 2 
    
    # Ganti dengan URL web Anda
    target_lab_url = "https://widia-utama.vercel.app" 
    
    print(f"Menguji XSS di: {target_lab_url}")
    
    # Kita tidak menggunakan parameter '?q=' karena web Anda mungkin tidak memakainya.
    # Kita modifikasi sedikit fungsinya agar menembak URL langsung.
    import requests
    
    payload = "<script>alert('XSS')</script>"
    try:
        # Menembak URL langsung
        response = requests.get(target_lab_url, timeout=10)
        
        # Cek apakah ada form atau input di web Anda
        if payload in response.text:
            print("Bingo! XSS terdeteksi.")
            # (Kode simpan ke DB tetap sama seperti sebelumnya)
            fid = save_finding_to_db(
                program_id_target, 
                "xss_simulation", 
                "Reflected XSS pada parameter",
                f"Payload terpantul di response. URL: {response.url}"
            )
            print(f"Temuan disimpan dengan ID: {fid}")
        else:
            print("Tidak ada XSS yang terdeteksi secara langsung.")
            print("Catatan: Ini normal untuk web statis (Vercel). Untuk uji XSS nyata, pastikan web Anda memiliki form input yang memproses data (seperti PHP/Node.js).")
            
    except Exception as e:
        print(f"Error: {str(e)}")
