import io
import cv2
import numpy as np
from PIL import Image, ImageChops

def get_file_info(image_data):
    img = Image.open(io.BytesIO(image_data))
    return {
        "size_bytes": len(image_data),
        "format": img.format or "Unknown",
        "dimensions": f"{img.width}x{img.height}",
        "color_mode": img.mode
    }

def get_ela_image(image_bytes, quality=90):
    """
    Error Level Analysis (ELA) preprocessing.
    """
    original = Image.open(io.BytesIO(image_bytes)).convert('RGB')
    
    temp_file = io.BytesIO()
    original.save(temp_file, "JPEG", quality=quality)
    temp_file.seek(0)
    resaved = Image.open(temp_file)
    
    ela_image = ImageChops.difference(original, resaved)
    
    extrema = ela_image.getextrema()
    max_diff = max([ex[1] for ex in extrema])
    if max_diff == 0:
        max_diff = 1
    scale = 255.0 / max_diff
    
    ela_image = ImageChops.multiply(ela_image, Image.new('RGB', ela_image.size, (int(scale), int(scale), int(scale))))
    return ela_image

def preprocess_for_cnn(image, size=(224, 224)):
    """
    Convert PIL image to standardized numpy array for CNN inference.
    """
    image = image.resize(size)
    img_array = np.asarray(image).astype(np.float32)
    
    img_array /= 255.0
    
    mean = np.array([0.485, 0.456, 0.406])
    std = np.array([0.229, 0.224, 0.225])
    img_array = (img_array - mean) / std
    
    img_array = img_array.transpose(2, 0, 1)
    img_array = np.expand_dims(img_array, axis=0)
    
    return img_array
