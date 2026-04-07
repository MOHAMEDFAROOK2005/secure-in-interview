import httpx
from fastapi import FastAPI, Request, HTTPException
from fastapi.responses import HTMLResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from fastapi.middleware.cors import CORSMiddleware
from datetime import datetime, timedelta
from typing import Optional

app = FastAPI(title="CVE Management System - Final")

# Security: Add CORS and custom security headers middleware
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["GET"],
    allow_headers=["*"],
)

@app.middleware("http")
async def add_security_headers(request: Request, call_next):
    response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["X-XSS-Protection"] = "1; mode=block"
    return response

# Mount static files and templates
app.mount("/static", StaticFiles(directory="static"), name="static")
templates = Jinja2Templates(directory="static")

NVD_API_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"

async def fetch_nvd(params: dict):
    async with httpx.AsyncClient(timeout=30.0) as client:
        try:
            response = await client.get(NVD_API_URL, params=params)
            response.raise_for_status()
            return response.json()
        except httpx.HTTPStatusError as e:
            raise HTTPException(status_code=e.response.status_code, detail=f"NVD Error: {e}")
        except Exception as e:
            raise HTTPException(status_code=500, detail=str(e))

@app.get("/")
async def root_redirect():
    from fastapi.responses import RedirectResponse
    return RedirectResponse(url="/cves/list")

@app.get("/cves/list", response_class=HTMLResponse)
async def list_view(request: Request):
    return templates.TemplateResponse("index.html", {"request": request})

@app.get("/cves/{cve_id}", response_class=HTMLResponse)
async def detail_view(request: Request, cve_id: str):
    return templates.TemplateResponse("details.html", {"request": request, "cve_id": cve_id})

@app.get("/api/cves/list")
@app.get("/api/cves/list/")
async def api_list(
    page: int = 1,
    limit: int = 10,
    cve_id: Optional[str] = None,
    start_date: Optional[str] = None,
    end_date: Optional[str] = None
):
    params = {
        "resultsPerPage": limit,
        "startIndex": (page - 1) * limit
    }
    if cve_id: params["cveId"] = cve_id
    
    if start_date:
        params["pubStartDate"] = f"{start_date}T00:00:00.000"
    if end_date:
        params["pubEndDate"] = f"{end_date}T23:59:59.999"

    data = await fetch_nvd(params)
    
    normalized = []
    for item in data.get("vulnerabilities", []):
        c = item.get("cve", {})
        normalized.append({
            "id": c.get("id"),
            "identifier": c.get("sourceIdentifier"),
            "published": c.get("published", "").split("T")[0],
            "lastModified": c.get("lastModified", "").split("T")[0],
            "status": c.get("vulnStatus")
        })

    return {"total_records": data.get("totalResults", 0), "data": normalized}

@app.get("/api/cves/{cve_id}")
@app.get("/api/cves/{cve_id}/")
async def api_detail(cve_id: str):
    data = await fetch_nvd({"cveId": cve_id})
    vulns = data.get("vulnerabilities", [])
    if not vulns: raise HTTPException(status_code=404, detail="CVE not found")
    
    c = vulns[0].get("cve", {})
    metrics = c.get("metrics", {})
    v3 = metrics.get("cvssMetricV31", metrics.get("cvssMetricV30", []))
    v2 = metrics.get("cvssMetricV2", [])
    
    def fmt_m(m):
        cd = m.get("cvssData", {})
        return {
            "version": cd.get("version"),
            "vector": cd.get("vectorString"),
            "score": cd.get("baseScore"),
            "severity": m.get("baseSeverity"),
            "exploitability": m.get("exploitabilityScore"),
            "impact": m.get("impactScore")
        }

    return {
        "id": c.get("id"),
        "description": next((d.get("value") for d in c.get("descriptions", []) if d.get("lang") == "en"), "N/A"),
        "metrics": {"v3": [fmt_m(m) for m in v3], "v2": [fmt_m(m) for m in v2]},
        "cpes": [
            {"criteria": cm.get("criteria"), "matchCriteriaId": cm.get("matchCriteriaId"), "vulnerable": "Yes" if cm.get("vulnerable") else "No"}
            for conf in c.get("configurations", []) for node in conf.get("nodes", []) for cm in node.get("cpeMatch", [])
        ]
    }

if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=8006)
