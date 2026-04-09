from reportlab.lib.pagesizes import A4
from reportlab.lib import colors
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import inch, cm
from reportlab.platypus import (
    SimpleDocTemplate, Paragraph, Spacer,
    Table, TableStyle, PageBreak, HRFlowable
)
from reportlab.lib.enums import TA_CENTER, TA_LEFT
from fastapi import APIRouter, HTTPException
from fastapi.responses import StreamingResponse
from collections import OrderedDict
import io
import uuid
import time
from datetime import datetime

router = APIRouter()

MAX_REPORTS = 100
report_store = OrderedDict()

def store_report(report_id: str, data: dict):
    if len(report_store) >= MAX_REPORTS:
        report_store.popitem(last=False)  # remove oldest
    report_store[report_id] = data

def get_report(report_id: str):
    return report_store.get(report_id, None)

COLOR_DARK    = colors.HexColor('#1a1a2e')  
COLOR_GREEN   = colors.HexColor('#00ff41')  
COLOR_ACCENT  = colors.HexColor('#16213e')  
COLOR_WHITE   = colors.white
COLOR_LIGHT   = colors.HexColor('#f0f0f0')  
COLOR_RED     = colors.HexColor('#ff4444')  
COLOR_YELLOW  = colors.HexColor('#ffaa00')  
COLOR_SAFE    = colors.HexColor('#00cc44')  

def safe_val(value, default='N/A', suffix=''):
    if value is None or value == '' or value == 0.0:
        return default
    if isinstance(value, float):
        return f"{value:.4f}{suffix}"
    return f"{value}{suffix}"

def title_bar(text):
    return Table(
        [[Paragraph(text,
            ParagraphStyle('title',
                fontName='Helvetica-Bold',
                fontSize=12,
                textColor=COLOR_WHITE))]],
        colWidths=['100%'],
        style=TableStyle([
            ('BACKGROUND', (0,0), (-1,-1), COLOR_DARK),
            ('PADDING', (0,0), (-1,-1), 8),
        ])
    )

def build_cover_page(data):
    story = []
    
    file_info = data.get('file_info', {})
    tamper = data.get('ela', {})
    exif = data.get('exif', {})
    
    # 1. Header bar
    header_style = ParagraphStyle(
        'HeaderTitle',
        fontName='Helvetica-Bold',
        fontSize=32,
        textColor=COLOR_WHITE,
        alignment=TA_CENTER
    )
    subheader_style = ParagraphStyle(
        'HeaderSub',
        fontName='Helvetica',
        fontSize=14,
        textColor=COLOR_GREEN,
        alignment=TA_CENTER
    )
    
    header_content = [
        Spacer(1, 10),
        Paragraph("PixelDNA", header_style),
        Spacer(1, 5),
        Paragraph("Digital Forensic Analysis Report", subheader_style),
        Spacer(1, 10)
    ]
    
    header_table = Table([[header_content]], colWidths=['100%'])
    header_table.setStyle(TableStyle([
        ('BACKGROUND', (0,0), (-1,-1), COLOR_DARK),
        ('ALIGN', (0,0), (-1,-1), 'CENTER'),
        ('VALIGN', (0,0), (-1,-1), 'MIDDLE'),
    ]))
    story.append(header_table)
    story.append(Spacer(1, 30))
    
    # 3. Report metadata table
    report_id = data.get('report_id', 'Unknown')
    filename = file_info.get('filename', 'Unknown')
    analysis_date = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    size_bytes = file_info.get('size_bytes', 0)
    size_kb = f"{size_bytes / 1024:.1f} KB" if size_bytes else "Unknown"
    
    meta_data = [
        ["Report ID", report_id],
        ["Filename", filename],
        ["Analysis Date", analysis_date],
        ["File Size", size_kb],
        ["Format", file_info.get('format', 'Unknown')],
        ["Dimensions", f"{file_info.get('width', '?')}x{file_info.get('height', '?')}"]
    ]
    
    meta_table = Table(meta_data, colWidths=['30%', '70%'])
    meta_table.setStyle(TableStyle([
        ('FONT', (0,0), (0,-1), 'Helvetica-Bold'),
        ('FONT', (1,0), (1,-1), 'Helvetica'),
        ('TEXTCOLOR', (0,0), (-1,-1), COLOR_DARK),
        ('GRID', (0,0), (-1,-1), 1, COLOR_LIGHT),
        ('PADDING', (0,0), (-1,-1), 8),
        ('BACKGROUND', (0,0), (0,-1), COLOR_LIGHT)
    ]))
    story.append(meta_table)
    story.append(Spacer(1, 40))
    
    # 5. FORENSIC SCORE
    tamper_prob = tamper.get('tampered_prob', 0.0)
    score = int(tamper_prob * 100) if tamper_prob else 0
    
    score_color = COLOR_SAFE
    score_text = "LOW RISK - Image appears authentic"
    if 40 <= score < 70:
        score_color = COLOR_YELLOW
        score_text = "MODERATE RISK - Further review recommended"
    elif score >= 70:
        score_color = COLOR_RED
        score_text = "HIGH RISK - Image shows signs of manipulation"
        
    score_table = Table([
        [Paragraph(f"{score}% Suspicion", ParagraphStyle(
            'ScoreNum', fontName='Helvetica-Bold', fontSize=28, textColor=score_color, alignment=TA_CENTER
        ))],
        [Paragraph(score_text, ParagraphStyle(
            'ScoreInterp', fontName='Helvetica', fontSize=12, alignment=TA_CENTER
        ))]
    ], colWidths=['100%'])
    
    score_table.setStyle(TableStyle([
        ('BOX', (0,0), (-1,-1), 2, score_color),
        ('PADDING', (0,0), (-1,-1), 15),
        ('BACKGROUND', (0,0), (-1,-1), colors.HexColor('#fafafa'))
    ]))
    
    story.append(score_table)
    story.append(Spacer(1, 40))
    
    # 6. FLAGS
    flags = []
    if exif.get('lat') and exif.get('lng'):
        flags.append(["\u2691", "GPS coordinates present in EXIF metadata"])
    if score >= 60:
        flags.append(["\u2691", "Image indicates possible tampering"])
    
    if data.get('fingerprint', {}).get('predicted_platform', 'Original') != 'Original':
        flags.append(["\u2691", "Image likely processed by social media/messaging platform"])

    if len(flags) == 0:
        flags.append(["\u2713", "No major forensic anomalies detected"])
        
    story.append(title_bar("Detected Flags"))
    
    flag_table = Table(flags, colWidths=['5%', '95%'])
    flag_table.setStyle(TableStyle([
        ('FONT', (0,0), (-1,-1), 'Helvetica'),
        ('TEXTCOLOR', (0,0), (0,-1), COLOR_RED if score >= 60 else COLOR_DARK),
        ('ALIGN', (0,0), (0,-1), 'CENTER'),
        ('PADDING', (0,0), (-1,-1), 8),
        ('BOTTOMPADDING', (0,0), (-1,-1), 6),
        ('LINEBELOW', (0,0), (-1,-1), 0.5, COLOR_LIGHT)
    ]))
    story.append(flag_table)

    return story

def build_exif_page(data):
    story = [title_bar("EXIF Metadata Extraction"), Spacer(1, 10)]
    exif = data.get('exif', {})
    file_info = data.get('file_info', {})
    
    make = safe_val(exif.get('make'))
    model = safe_val(exif.get('model'))
    dt = safe_val(exif.get('datetime'))
    soft = safe_val(exif.get('software'))
    
    lat = exif.get('lat')
    lng = exif.get('lng')
    alt = exif.get('altitude')
    lat_val = Paragraph(f"{lat:.6f}", ParagraphStyle('Code', fontName='Courier')) if lat else "N/A"
    lng_val = Paragraph(f"{lng:.6f}", ParagraphStyle('Code', fontName='Courier')) if lng else "N/A"
    alt_val = Paragraph(f"{alt}", ParagraphStyle('Code', fontName='Courier')) if alt else "N/A"

    iso = safe_val(exif.get('iso'))
    focal = safe_val(exif.get('focal_length'))
    fmt = safe_val(file_info.get('format'))
    color_mode = safe_val(file_info.get('mode'))
    dims = f"{file_info.get('width', '?')}x{file_info.get('height', '?')}"
    
    table_data = [
        ["Field", "Value"],
        ["Camera Make", make],
        ["Camera Model", model],
        ["Date Taken", dt],
        ["Software", soft],
        ["GPS Latitude", lat_val],
        ["GPS Longitude", lng_val],
        ["GPS Altitude", alt_val],
        ["Focal Length", focal],
        ["ISO", iso],
        ["Image Format", fmt],
        ["Color Mode", color_mode],
        ["Dimensions", dims]
    ]
    
    t = Table(table_data, colWidths=['35%', '65%'])
    style = [
        ('BACKGROUND', (0,0), (-1,0), COLOR_DARK),
        ('TEXTCOLOR', (0,0), (-1,0), COLOR_WHITE),
        ('FONT', (0,0), (-1,0), 'Helvetica-Bold'),
        ('FONT', (0,1), (0,-1), 'Helvetica-Bold'),
        ('FONT', (1,1), (1,-1), 'Helvetica'),
        ('GRID', (0,0), (-1,-1), 1, COLOR_LIGHT),
        ('PADDING', (0,0), (-1,-1), 8),
    ]
    for i in range(1, len(table_data)):
        if i % 2 == 0:
            style.append(('BACKGROUND', (0,i), (-1,i), COLOR_LIGHT))
            
    t.setStyle(TableStyle(style))
    story.append(t)
    return story

def build_analysis_page(data):
    story = []
    
    # 1. Tamper Detection
    story.append(title_bar("ELA Tamper Detection"))
    tamper = data.get('ela', {})
    is_tamp = tamper.get('tampered', False)
    verd = 'TAMPERED' if is_tamp else 'AUTHENTIC'
    conf_t = tamper.get('confidence', 0.0) * 100
    auth_p = tamper.get('authentic_prob', 0.0) * 100
    tamp_p = tamper.get('tampered_prob', 0.0) * 100
    status = tamper.get('status', 'Unknown')
    
    v_style = ParagraphStyle('Verdict', fontName='Helvetica-Bold', textColor=COLOR_WHITE, alignment=TA_CENTER)
    v_color = COLOR_RED if verd == 'TAMPERED' else COLOR_SAFE if verd == 'AUTHENTIC' else COLOR_DARK
    verd_p = Paragraph(verd, v_style)
    
    t_data = [
        ["Verdict", verd_p],
        ["Confidence", f"{conf_t:.1f}%"],
        ["Auth Prob", f"{auth_p:.1f}%"],
        ["Tamper Prob", f"{tamp_p:.1f}%"],
        ["Status", status]
    ]
    
    t1 = Table(t_data, colWidths=['35%', '65%'])
    s1 = [
        ('FONT', (0,0), (0,-1), 'Helvetica-Bold'),
        ('FONT', (1,0), (1,-1), 'Helvetica'),
        ('GRID', (0,0), (-1,-1), 1, COLOR_LIGHT),
        ('PADDING', (0,0), (-1,-1), 8),
        ('BACKGROUND', (1,0), (1,0), v_color),
    ]
    t1.setStyle(TableStyle(s1))
    story.append(t1)
    story.append(Spacer(1, 25))
    
    # 2. Platform Fingerprinting
    story.append(title_bar("Platform Fingerprinting"))
    fp = data.get('platform_fingerprint', {})
    plat = fp.get('predicted_platform', 'Unknown')
    plat_conf = fp.get('confidence', 0.0) * 100
    plat_status = fp.get('status', 'Unknown')
    
    f_data = [
        ["Predicted Platform", plat],
        ["Confidence", f"{plat_conf:.1f}%"],
        ["Status", plat_status]
    ]
    t2 = Table(f_data, colWidths=['35%', '65%'])
    t2.setStyle(TableStyle([
        ('FONT', (0,0), (0,-1), 'Helvetica-Bold'),
        ('FONT', (1,0), (1,-1), 'Helvetica'),
        ('GRID', (0,0), (-1,-1), 1, COLOR_LIGHT),
        ('PADDING', (0,0), (-1,-1), 8),
    ]))
    story.append(t2)
    story.append(Spacer(1, 10))
    
    probs = fp.get('probabilities', {})
    if probs:
        p_data = [["Platform", "Probability", "Bar"]]
        for p_name, p_val in probs.items():
            prob_percent = p_val * 100
            bars = int(p_val * 20)
            bar_str = '\u2588' * bars + '\u2591' * (20 - bars)
            p_data.append([p_name, f"{prob_percent:.1f}%", Paragraph(bar_str, ParagraphStyle('Bar', fontName='Courier'))])
            
        t_prob = Table(p_data, colWidths=['30%', '20%', '50%'])
        t_prob.setStyle(TableStyle([
            ('BACKGROUND', (0,0), (-1,0), COLOR_DARK),
            ('TEXTCOLOR', (0,0), (-1,0), COLOR_WHITE),
            ('FONT', (0,0), (-1,-1), 'Helvetica'),
            ('FONT', (0,0), (-1,0), 'Helvetica-Bold'),
            ('GRID', (0,0), (-1,-1), 1, COLOR_LIGHT),
            ('PADDING', (0,0), (-1,-1), 6),
        ]))
        story.append(t_prob)
    story.append(Spacer(1, 25))
    
    # 3. Geolocation Prediction
    story.append(title_bar("Geolocation Prediction"))
    geo = data.get('geolocation', {})
    g_cont = geo.get('predicted_continent', 'Unknown')
    g_country = geo.get('predicted_country', 'Unknown')
    g_region = geo.get('predicted_region', 'Unknown')
    g_conf = geo.get('confidence', 0.0) * 100
    coords_est = geo.get('coordinates_estimate', {})
    
    g_data = [
        ["Predicted Continent", g_cont],
        ["Predicted Country", g_country],
        ["Predicted Region", g_region],
        ["Confidence", f"{g_conf:.1f}%"],
        ["Est. Latitude", safe_val(coords_est.get('latitude'))],
        ["Est. Longitude", safe_val(coords_est.get('longitude'))]
    ]
    t3 = Table(g_data, colWidths=['35%', '65%'])
    t3.setStyle(TableStyle([
        ('FONT', (0,0), (0,-1), 'Helvetica-Bold'),
        ('FONT', (1,0), (1,-1), 'Helvetica'),
        ('GRID', (0,0), (-1,-1), 1, COLOR_LIGHT),
        ('PADDING', (0,0), (-1,-1), 8),
    ]))
    story.append(t3)
    
    return story

def build_technical_page(data):
    story = []
    
    # 1. PRNU
    story.append(title_bar("Camera Sensor Fingerprint (PRNU)"))
    prnu = data.get('prnu', {})
    ex = "Yes" if prnu.get('extracted') else "No"
    phash = prnu.get('hash', 'N/A')
    p_p = Paragraph(phash, ParagraphStyle('Courier', fontName='Courier'))
    
    t_data = [
        ["Fingerprint Extracted", ex],
        ["SHA-256 Hash", p_p]
    ]
    t1 = Table(t_data, colWidths=['35%', '65%'])
    t1.setStyle(TableStyle([
        ('FONT', (0,0), (0,-1), 'Helvetica-Bold'),
        ('FONT', (1,0), (1,-1), 'Helvetica'),
        ('GRID', (0,0), (-1,-1), 1, COLOR_LIGHT),
        ('PADDING', (0,0), (-1,-1), 8),
    ]))
    story.append(t1)
    story.append(Spacer(1, 25))
    
    # 2. File Info
    story.append(title_bar("File Technical Information"))
    file_info = data.get('file_info', {})
    f_data = []
    for k, v in file_info.items():
        f_data.append([str(k).capitalize().replace('_', ' '), safe_val(v)])
        
    if not f_data:
        f_data = [["No data available", ""]]
        
    t2 = Table(f_data, colWidths=['35%', '65%'])
    t2.setStyle(TableStyle([
        ('FONT', (0,0), (0,-1), 'Helvetica-Bold'),
        ('FONT', (1,0), (1,-1), 'Helvetica'),
        ('GRID', (0,0), (-1,-1), 1, COLOR_LIGHT),
        ('PADDING', (0,0), (-1,-1), 8),
    ]))
    story.append(t2)
    story.append(Spacer(1, 80))
    
    # 3. Disclaimer
    story.append(HRFlowable(width="100%", thickness=1, color=COLOR_DARK))
    story.append(Spacer(1, 10))
    
    disc_text = (
        "DISCLAIMER: This report is generated by PixelDNA "
        "for digital forensic analysis purposes only. "
        "Results are based on algorithmic analysis and "
        "machine learning inference. All findings should "
        "be verified by a qualified digital forensics "
        "professional before use in legal or official "
        "proceedings. Anthropic and PixelDNA developers "
        "assume no liability for decisions made based "
        "on this report."
    )
    story.append(Paragraph(disc_text, ParagraphStyle(
        'Disclaimer',
        fontName='Times-Italic',
        fontSize=9,
        textColor=colors.HexColor('#555555'),
        alignment=TA_CENTER
    )))
    
    return story

def generate_pdf(analysis_data: dict) -> bytes:
    try:
        buffer = io.BytesIO()
        doc = SimpleDocTemplate(
            buffer,
            pagesize=A4,
            rightMargin=1.5*cm,
            leftMargin=1.5*cm,
            topMargin=1.5*cm,
            bottomMargin=1.5*cm
        )
        story = []
        
        story += build_cover_page(analysis_data)
        story.append(PageBreak())
        story += build_exif_page(analysis_data)
        story.append(PageBreak())
        story += build_analysis_page(analysis_data)
        story.append(PageBreak())
        story += build_technical_page(analysis_data)
        
        doc.build(story)
        return buffer.getvalue()
    except Exception as e:
        error_buffer = io.BytesIO()
        doc = SimpleDocTemplate(error_buffer, pagesize=A4)
        doc.build([Paragraph(f"Report generation error: {str(e)}", getSampleStyleSheet()['Normal'])])
        return error_buffer.getvalue()

@router.get("/api/report/{report_id}")
async def download_report(report_id: str):
    data = get_report(report_id)
    if not data:
        raise HTTPException(
            status_code=404,
            detail="Report not found or expired"
        )
    try:
        pdf_bytes = generate_pdf(data)
        filename = f"PixelDNA_Report_{report_id[:8]}.pdf"
        return StreamingResponse(
            io.BytesIO(pdf_bytes),
            media_type="application/pdf",
            headers={
                "Content-Disposition": f"attachment; filename={filename}"
            }
        )
    except Exception as e:
        raise HTTPException(
            status_code=500,
            detail=f"PDF generation failed: {str(e)}"
        )
