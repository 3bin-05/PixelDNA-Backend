from app.models.ml_loader import ml_loader
from PIL import Image
import io
import numpy as np

PLATFORM_CLASSES = [
    "Original", "WhatsApp", "Telegram",
    "Instagram", "Facebook", "Twitter", "Signal"
]

def classify_platform(image_pil, session):
    if session is None:
        return {
            "predicted_platform": "Unknown",
            "confidence": 0.0,
            "probabilities": {p: 0.0 for p in PLATFORM_CLASSES},
            "status": "model_not_loaded"
        }
        
    try:
        # Preprocessing (pure numpy matching train.py)
        # Resize 224x224
        img = image_pil.resize((224, 224), Image.BILINEAR)
        # Convert to float32 / 255.0
        img_np = np.array(img).astype(np.float32) / 255.0
        # Normalize
        mean = np.array([0.485, 0.456, 0.406])
        std  = np.array([0.229, 0.224, 0.225])
        img_np = (img_np - mean) / std
        # Transpose HWC -> CHW
        img_np = img_np.transpose(2, 0, 1)
        # Add batch dim
        input_tensor = np.expand_dims(img_np, axis=0).astype(np.float32)
        
        # Run ONNX inference
        input_name = session.get_inputs()[0].name
        result = session.run(None, {input_name: input_tensor})
        logits = result[0][0]  # shape (1, 7) -> (7,)
        
        # Apply Softmax manually with stability trick
        exp_logits = np.exp(logits - np.max(logits))
        probs = exp_logits / np.sum(exp_logits)
        
        # Map string keys to probability floats
        prob_dict = {p: float(probs[i]) for i, p in enumerate(PLATFORM_CLASSES)}
        
        # Top-1 calculation
        best_idx = int(np.argmax(probs))
        best_platform = PLATFORM_CLASSES[best_idx]
        best_confidence = float(probs[best_idx])
        
        return {
            "predicted_platform": best_platform,
            "confidence": best_confidence,
            "probabilities": prob_dict,
            "status": "success"
        }
    except Exception as e:
        print(f"Platform inference error: {e}")
        return {
            "predicted_platform": "Unknown",
            "confidence": 0.0,
            "probabilities": {p: 0.0 for p in PLATFORM_CLASSES},
            "status": "inference_error"
        }

def predict_platform(image_data):
    """Detect which platform processed the image using ML"""
    # 1. Parse raw bytes to PIL Image (RGB)
    img = Image.open(io.BytesIO(image_data)).convert('RGB')
    
    # 2. Call the core ML logic with the ONNX session
    return classify_platform(img, ml_loader.platform_session)
