# CVE Management System - Final

A premium, localized, and security-hardened web application for viewing real-time CVE data from the NVD API 2.0.

## Key Refinements
- **Stateless Architecture:** Fetches data directly from NVD; no local database required.
- **Explicit Filtering:** Added a "Filter" button for a more controlled and professional user experience.
- **Security Hardened:** Implemented `X-Content-Type-Options`, `X-Frame-Options`, and `X-XSS-Protection` headers.
- **Clean Code (Sonarqube):** Resolved linting issues (cognitive complexity, `parseInt`, global scoping).
- **Premium UI:** Glassmorphic "Nexus Dark" aesthetic optimized for modern displays.

## Setup & Execution
1. **Navigate to Project Directory:**
   ```bash
   cd "CVE_Management_System_Final"
   ```
2. **Install Requirements:**
   ```bash
   pip install fastapi uvicorn httpx jinja2
   ```
3. **Run the Server:**
   ```bash
   uvicorn main:app --reload
   ```
4. **Access the Web Interface:**
   `http://localhost:8000/cves/list`

## Project Structure
- `main.py`: FastAPI backend with NVD proxy logic and security middleware.
- `static/`: Contains the refined HTML, CSS, and JS assets.
- `README.md`: Project documentation and setup guide.
