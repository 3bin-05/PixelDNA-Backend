from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from app.routers import analysis, report
from app.models.ml_loader import ml_loader
from contextlib import asynccontextmanager

@asynccontextmanager
async def lifespan(app: FastAPI):
    # Startup: load all models
    ml_loader.load_all()
    yield
    # Shutdown: nothing needed

app = FastAPI(
    title="PixelDNA API",
    version="1.0.0",
    lifespan=lifespan
)

# Configure CORS
origins = [
    "http://localhost:5173",
    "http://localhost:3000",
    "https://pixeldna.vercel.app",
    "https://*.vercel.app"
]

app.add_middleware(
    CORSMiddleware,
    allow_origins=origins,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Include routers
app.include_router(analysis.router, prefix="/api", tags=["Analysis"])
app.include_router(report.router, tags=["Report"])

# Root endpoint
@app.get("/")
async def root():
    return {"message": "PixelDNA API is running", "status": "online"}

@app.get("/api/health")
async def health():
    return {
        "status": "ok",
        "models": {
            "tamper":   ml_loader.tamper_session is not None,
            "platform": ml_loader.platform_session is not None,
            "geo":      ml_loader.geo_session is not None
        },
        "version": "1.0.0"
    }

@app.post("/api/admin/reload-models")
async def reload_models():
    ml_loader.reload()
    return {
        "tamper":   ml_loader.tamper_session is not None,
        "platform": ml_loader.platform_session is not None,
        "geo":      ml_loader.geo_session is not None
    }

if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=8000)
