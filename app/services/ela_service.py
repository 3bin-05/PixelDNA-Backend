from app.models.ml_loader import ml_loader
from app.utils.image_utils import get_ela_image
import io
import numpy as np
import base64
import cv2
from PIL import Image

def apply_heatmap_colormap(ela_pil):
    """
    Apply a JET colormap to raw ELA for forensic visibility.
    """
    # Convert ELA to grayscale numpy
    ela_np = np.array(ela_pil.convert('L'))
    
    # Enhance contrast via normalization
    ela_np = cv2.normalize(ela_np, None, 0, 255, cv2.NORM_MINMAX)
    
    # Apply JET colormap (Forensic Standard)
    # Blue = Low Diff, Red = High Diff
    heatmap = cv2.applyColorMap(ela_np.astype(np.uint8), cv2.COLORMAP_JET)
    
    # OpenCV BGR -> RGB
    heatmap_rgb = cv2.cvtColor(heatmap, cv2.COLOR_BGR2RGB)
    
    return Image.fromarray(heatmap_rgb)

def get_suspicious_regions(ela_pil):
    """
    Dividing image into 3x3 grid to detect spatial suspicion hotspots.
    """
    ela_np = np.array(ela_pil.convert('L'))
    h, w = ela_np.shape
    regions = []
    
    # 3x3 Grid definition
    grid = [
        ("top-left",     ela_np[:h//3, :w//3]),
        ("top-center",   ela_np[:h//3, w//3:2*w//3]),
        ("top-right",    ela_np[:h//3, 2*w//3:]),
        ("mid-left",     ela_np[h//3:2*h//3, :w//3]),
        ("center",       ela_np[h//3:2*h//3, w//3:2*w//3]),
        ("mid-right",    ela_np[h//3:2*h//3, 2*w//3:]),
        ("bottom-left",  ela_np[2*h//3:, :w//3]),
        ("bottom-center",ela_np[2*h//3:, w//3:2*w//3]),
        ("bottom-right", ela_np[2*h//3:, 2*w//3:]),
    ]
    
    for name, region in grid:
        if region.size == 0: continue
        score = float(np.mean(region)) / 255.0
        if score > 0.05: # Minimal sensitivity threshold
            activity = (
                "high"   if score > 0.4 else
                "medium" if score > 0.15 else
                "low"
            )
            regions.append({
                "quadrant": name,
                "activity": activity,
                "score": round(score, 3)
            })
    
    # Sort by score descending
    return sorted(regions, key=lambda x: x["score"], reverse=True)

def classify_tampering(ela_pil, session):
    if session is None:
        return {
            "tampered": False,
            "confidence": 0.0,
            "authentic_prob": 0.0,
            "tampered_prob": 0.0,
            "status": "model_not_loaded"
        }
    try:
        # Resize to match training
        img = ela_pil.resize((224, 224), Image.BILINEAR)
        img_np = np.array(img).astype(np.float32) / 255.0
        
        # Standard normalization [0.485, 0.456, 0.406]
        mean = np.array([0.485, 0.456, 0.406])
        std  = np.array([0.229, 0.224, 0.225])
        img_np = (img_np - mean) / std
        
        img_np = img_np.transpose(2, 0, 1)
        input_tensor = np.expand_dims(img_np, axis=0).astype(np.float32)
        
        input_name = session.get_inputs()[0].name
        result = session.run(None, {input_name: input_tensor})
        logits = result[0][0]
        
        exp_logits = np.exp(logits - np.max(logits))
        probs = exp_logits / np.sum(exp_logits)
        
        authentic_prob = float(probs[0])
        tampered_prob = float(probs[1])
        
        return {
            "tampered": tampered_prob > 0.6, # Tuned for forensic sensitivity
            "confidence": float(max(authentic_prob, tampered_prob)),
            "authentic_prob": authentic_prob,
            "tampered_prob": tampered_prob,
            "status": "success"
        }
    except Exception as e:
        print(f"Tamper inference error: {e}")
        return {
            "tampered": False,
            "confidence": 0.0,
            "authentic_prob": 0.0,
            "tampered_prob": 0.0,
            "status": "inference_error"
        }

def perform_ela(image_data, quality=90):
    # 1. Get Base ELA
    ela_pil = get_ela_image(image_data, quality=quality)
    
    # 2. ML Classification
    classification = classify_tampering(ela_pil, ml_loader.tamper_session)
    
    # 3. Enhanced Visualization (JET Heatmap)
    ela_colored = apply_heatmap_colormap(ela_pil)
    
    # 4. Regional Analysis
    regions = get_suspicious_regions(ela_pil)
    
    # Encode Heatmaps
    def to_base64(pil_img):
        buf = io.BytesIO()
        pil_img.save(buf, format="PNG")
        return f"data:image/png;base64,{base64.b64encode(buf.getvalue()).decode()}"
    
    return {
        **classification,
        "heatmap_base64": to_base64(ela_pil),
        "heatmap_colored_base64": to_base64(ela_colored),
        "suspicious_regions": regions,
        "ela_quality_used": quality
    }
