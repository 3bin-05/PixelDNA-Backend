from fastapi import APIRouter, UploadFile, File, HTTPException, Query
from app.services import exif_service, ela_service, fingerprint_service, geolocation_service, prnu_service
from app.utils.image_utils import get_file_info
import io
from PIL import Image
import uuid
from app.routers.report import store_report

router = APIRouter()

@router.post("/analyze")
async def analyze_image(
    file: UploadFile = File(...),
    ela_quality: int = Query(90, ge=70, le=95)
):
    if not file.content_type.startswith("image/"):
        raise HTTPException(status_code=400, detail="Invalid file type. Only images are allowed.")

    try:
        image_data = await file.read()
        
        # Extract File Info
        file_info = get_file_info(image_data)
        
        # Run Forensic Services
        exif_info = exif_service.extract_exif(image_data)
        ela_result = ela_service.perform_ela(image_data, quality=ela_quality)
        fingerprint = fingerprint_service.predict_platform(image_data)
        geo_prediction = geolocation_service.predict_location(image_data)
        prnu_result = prnu_service.extract_prnu(image_data)

        # Calculate Forensic Score (Heuristic approach for UI)
        suspicion_score = 0.0
        flags = []
        
        if ela_result["tampered"]:
            suspicion_score += 0.4
            flags.append("Image appears tampered (ELA Analysis)")
            
        if fingerprint["predicted_platform"] != "Original/Camera":
            suspicion_score += 0.2
            flags.append(f"Platform: {fingerprint['predicted_platform']} signatures detected")
            
        if exif_info.get("gps", {}).get("latitude"):
            flags.append("Native GPS coordinates present")
            
        if geo_prediction["predicted_country"] != "Detecting...":
            flags.append(f"Geolocation: {geo_prediction['predicted_country']} predicted")
            
        # Ensure score is within bounding box
        suspicion_score = min(suspicion_score, 1.0)
        
        forensic_score = {
            "overall_suspicion": round(suspicion_score, 2),
            "flags": flags
        }
        
        report_id = str(uuid.uuid4())

        # Consolidate Hardware Identity
        hardware_info = {
            "make": exif_info.get("make", "Unknown"),
            "model": exif_info.get("model", "Unknown"),
            "software": exif_info.get("software"),
            "sensor_hash": prnu_result.get("fingerprint_hash"),
            "is_original": fingerprint["predicted_platform"] == "Original"
        }

        result = {
            "status": "success",
            "report_id": report_id,
            "filename": file.filename,
            "file_info": file_info,
            "hardware_info": hardware_info,
            "exif": exif_info,
            "ela": ela_result,
            "platform_fingerprint": fingerprint,
            "geolocation": geo_prediction,
            "prnu": prnu_result,
            "forensic_score": forensic_score
        }
        
        store_report(report_id, result)
        
        return result
    except Exception as e:
        print(f"Error analyzing image: {str(e)}")
        raise HTTPException(status_code=500, detail=str(e))

