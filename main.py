from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from routers import process

app = FastAPI(title="SecureFile API")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://secur-file.vercel.app", "https://secur-file.vercel.app", "http://localhost:5173", "http://192.168.1.69:5173"],
    allow_methods=["*"],
    allow_headers=["*"],
)

@app.get("/health")
def health():
    return {"status": "ok", "message": "SecureFile backend is running."}

app.include_router(process.router, prefix="/api")

if __name__ == "__main__":
    import uvicorn
    uvicorn.run("main:app", host="192.168.1.69", port=8000, reload=False)