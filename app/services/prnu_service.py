import cv2
import numpy as np
from PIL import Image
import io
import base64
import hashlib

def extract_prnu(image_data):
    """
    Extracts a simplified Photo Response Non-Uniformity (PRNU) noise pattern.
    Used to identify the sensor fingerprint.
    """
    # 1. Load image
    img = Image.open(io.BytesIO(image_data)).convert('L') # Grayscale
    img_array = np.array(img).astype(np.float32)
    
    # 2. Extract Noise: Original - Denoised
    # Use a 3x3 median filter as a simple denoiser
    denoised = cv2.medianBlur(img_array, 3)
    noise_residual = img_array - denoised
    
    # 3. Normalize for visualization (0-255)
    noise_norm = cv2.normalize(noise_residual, None, 0, 255, cv2.NORM_MINMAX).astype(np.uint8)
    
    # 4. Generate hash of the noise pattern (fingerprint)
    fingerprint_hash = hashlib.sha256(noise_residual.tobytes()).hexdigest()
    
    # 5. Encode snippet for visualization
    # To save bandwidth, we take a 256x256 center crop for the UI
    h, w = noise_norm.shape
    cy, cx = h // 2, w // 2
    crop = noise_norm[max(0, cy-128):min(h, cy+128), max(0, cx-128):min(w, cx+128)]
    
    buffered = io.BytesIO()
    Image.fromarray(crop).save(buffered, format="PNG")
    noise_str = base64.b64encode(buffered.getvalue()).decode()
    
    return {
        "camera_fingerprint_extracted": True,
        "fingerprint_hash": fingerprint_hash,
        "noise_pattern_base64": f"data:image/png;base64,{noise_str}"
    }
