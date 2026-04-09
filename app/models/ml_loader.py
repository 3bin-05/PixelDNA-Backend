from pathlib import Path

BACKEND_DIR = Path(__file__).parent.parent.parent
ML_DIR = BACKEND_DIR / "ml"

TAMPER_MODEL_PATH    = ML_DIR / "tamper_model.onnx"
PLATFORM_MODEL_PATH  = ML_DIR / "platform_model.onnx"
GEO_MODEL_PATH       = ML_DIR / "geolocation_model.onnx"

class MLLoader:
    def __init__(self):
        self.tamper_session   = None
        self.platform_session = None
        self.geo_session      = None
        self._loaded          = False

    def load_all(self):
        if self._loaded:
            return
        print("\n" + "="*50)
        print("PixelDNA ML Model Loader")
        print("="*50)
        
        self.tamper_session   = self._load(
            TAMPER_MODEL_PATH,   "Tamper Detection")
        self.platform_session = self._load(
            PLATFORM_MODEL_PATH, "Platform Fingerprint")
        self.geo_session      = self._load(
            GEO_MODEL_PATH,      "Geolocation")
        
        print("="*50)
        loaded = sum(1 for s in [
            self.tamper_session,
            self.platform_session,
            self.geo_session
        ] if s is not None)
        print(f"Models loaded: {loaded}/3")
        if loaded < 3:
            print("⚠️  Missing models will use fallback values")
            print("   Train models in Google Colab then")
            print("   place .onnx files in the /ml directory")
        print("="*50 + "\n")
        self._loaded = True

    def _load(self, path: Path, name: str):
        try:
            import onnxruntime as ort
            if not path.exists():
                print(f"⚠️  {name}: not found at {path.name}")
                return None
            session = ort.InferenceSession(
                str(path),
                providers=['CPUExecutionProvider']
            )
            size_mb = path.stat().st_size / (1024 * 1024)
            print(f"✅  {name}: loaded ({size_mb:.1f} MB)")
            return session
        except Exception as e:
            print(f"❌  {name}: failed to load — {e}")
            return None

    def reload(self):
        self._loaded = False
        self.tamper_session   = None
        self.platform_session = None
        self.geo_session      = None
        self.load_all()

# Global singleton instance
ml_loader = MLLoader()
