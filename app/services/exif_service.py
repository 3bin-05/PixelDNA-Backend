import io
import exifread
from PIL import Image

def extract_exif(image_bytes):
    # 1. Use Pillow for basic image Info
    img = Image.open(io.BytesIO(image_bytes))
    basic_info = {
        "format": img.format,
        "mode": img.mode,
        "size": f"{img.width}x{img.height}"
    }

    # 2. Use ExifRead for more forensic data
    tags = exifread.process_file(io.BytesIO(image_bytes))
    
    exif_data = {
        "make": str(tags.get("Image Make", "N/A")),
        "model": str(tags.get("Image Model", "N/A")),
        "datetime": str(tags.get("Image DateTime", "N/A")),
        "software": str(tags.get("Image Software", "N/A")),
        "gps": {}
    }

    # Extract GPS info
    lat_ref = tags.get("GPS GPSLatitudeRef")
    lat_val = tags.get("GPS GPSLatitude")
    lon_ref = tags.get("GPS GPSLongitudeRef")
    lon_val = tags.get("GPS GPSLongitude")

    if lat_val and lat_ref and lon_val and lon_ref:
        try:
            exif_data["gps"] = {
                "latitude": _convert_to_degrees(lat_val),
                "longitude": _convert_to_degrees(lon_val),
                "latitude_ref": str(lat_ref),
                "longitude_ref": str(lon_ref)
            }
            # Adjust sign based on reference
            if str(lat_ref) != "N":
                exif_data["gps"]["latitude"] = -exif_data["gps"]["latitude"]
            if str(lon_ref) != "E":
                exif_data["gps"]["longitude"] = -exif_data["gps"]["longitude"]
        except Exception:
            pass

    return {**basic_info, **exif_data}

def _convert_to_degrees(value):
    """
    Helper function to convert the GPS coordinates stored in the EXIF to degress in float format
    :param value:
    :type value: exifread.utils.Ratio
    :rtype: float
    """
    d = float(value.values[0].num) / float(value.values[0].den)
    m = float(value.values[1].num) / float(value.values[1].den)
    s = float(value.values[2].num) / float(value.values[2].den)

    return d + (m / 60.0) + (s / 3600.0)
