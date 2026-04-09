import os
import json
import io
import numpy as np
from PIL import Image
from app.models.ml_loader import ml_loader

LABELS_PATH = os.path.join(
    os.path.dirname(__file__),
    '..', 'models', 'labels.json'
)

try:
    with open(LABELS_PATH) as f:
        LABELS = json.load(f)
    COUNTRIES = LABELS.get('countries', [])
    CONTINENTS = LABELS.get('continents', [])
    COUNTRY_TO_CONTINENT = LABELS.get('country_to_continent', {})
    COUNTRY_TO_COORDS = LABELS.get('country_to_coords', {})
except Exception as e:
    print(f"WARNING: labels.json not found: {e}")
    COUNTRIES = []
    CONTINENTS = []
    COUNTRY_TO_CONTINENT = {}
    COUNTRY_TO_COORDS = {}

def predict_geolocation(image_pil, session):
    if session is not None and not COUNTRIES:
        return {
            "predicted_continent": "Unknown",
            "predicted_country": "Unknown",
            "predicted_region": "Unknown",
            "confidence": 0.0,
            "coordinates_estimate": {
                "latitude": 0.0,
                "longitude": 0.0
            },
            "status": "labels_not_found"
        }
        
    if session is None:
        return {
            "predicted_continent": "Detecting...",
            "predicted_country": "Detecting...",
            "predicted_region": "Detecting...",
            "confidence": 0.0,
            "coordinates_estimate": {
                "latitude": 0.0,
                "longitude": 0.0
            },
            "status": "model_not_loaded"
        }

    try:
        # Preprocessing (pure numpy matching train.py)
        img = image_pil.resize((224, 224), Image.BILINEAR)
        img_np = np.array(img).astype(np.float32) / 255.0
        
        mean = np.array([0.485, 0.456, 0.406])
        std  = np.array([0.229, 0.224, 0.225])
        img_np = (img_np - mean) / std
        
        img_np = img_np.transpose(2, 0, 1)
        input_tensor = np.expand_dims(img_np, axis=0).astype(np.float32)
        
        # Inference - multi output 
        input_name = session.get_inputs()[0].name
        results = session.run(None, {input_name: input_tensor})
        continent_logits = results[0][0]
        country_logits   = results[1][0]
        coords_raw       = results[2][0]
        
        # Softmax on country logits
        exp_c = np.exp(country_logits - np.max(country_logits))
        country_probs = exp_c / np.sum(exp_c)
        best_country_idx = int(np.argmax(country_probs))
        
        if best_country_idx < len(COUNTRIES):
            best_country = COUNTRIES[best_country_idx]
        else:
            best_country = "Unknown"
            
        country_confidence = float(country_probs[best_country_idx])
        
        # Softmax on continent logits 
        exp_cont = np.exp(continent_logits - np.max(continent_logits))
        continent_probs = exp_cont / np.sum(exp_cont)
        best_cont_idx = int(np.argmax(continent_probs))
        
        if best_cont_idx < len(CONTINENTS):
            best_continent = CONTINENTS[best_cont_idx]
        else:
            best_continent = "Unknown"
            
        # Denormalize coordinates
        pred_lat = float(coords_raw[0]) * 90.0
        pred_lng = float(coords_raw[1]) * 180.0
        
        # Cross reference continent from labels.json config mapping
        predicted_continent = COUNTRY_TO_CONTINENT.get(
            best_country, best_continent
        )
        
        # Region fallback 
        predicted_region = predicted_continent
        
        # Optional Geopy enhancement via reverse geocoding
        try:
            from geopy.geocoders import Nominatim
            from geopy.exc import GeocoderTimedOut
            
            geolocator = Nominatim(
                user_agent="pixeldna_forensics",
                timeout=3
            )
            location = geolocator.reverse(
                f"{pred_lat}, {pred_lng}",
                language='en'
            )
            if location and hasattr(location, 'raw') and location.raw.get('address'):
                addr = location.raw['address']
                predicted_region = addr.get('state',
                                   addr.get('region',
                                   predicted_continent))
        except Exception:
            pass  # geopy failed gracefully
            
        # Check training status from metadata
        is_trained = True
        summary_path = os.path.join(os.path.dirname(ml_loader.geo_session._model_path if hasattr(ml_loader.geo_session, '_model_path') else ''), 'geolocation_model_summary.json')
        # Simple fallback check for placeholder model
        if country_confidence < 0.1 and abs(pred_lat) < 0.01 and abs(pred_lng) < 0.01:
            is_trained = False

        return {
            "predicted_continent": predicted_continent,
            "predicted_country": best_country,
            "predicted_region": predicted_region,
            "confidence": country_confidence,
            "coordinates_estimate": {
                "latitude": round(pred_lat, 6),
                "longitude": round(pred_lng, 6)
            },
            "is_trained": is_trained,
            "status": "success"
        }
    except Exception as e:
        print(f"Geolocation ML inference error: {e}")
        return {
            "predicted_continent": "Unknown",
            "predicted_country": "Unknown",
            "predicted_region": "Unknown",
            "confidence": 0.0,
            "coordinates_estimate": {
                "latitude": 0.0,
                "longitude": 0.0
            },
            "status": "inference_error"
        }

def predict_location(image_data):
    """Analyze image bytes using ML to find geographic origins."""
    img = Image.open(io.BytesIO(image_data)).convert('RGB')
    return predict_geolocation(img, ml_loader.geo_session)
