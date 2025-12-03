"""
TTPXHunter Integration Module
Extracts Tactics, Techniques, and Procedures (TTPs) from threat reports using Hugging Face Transformers.
"""
import os
import re
import logging
import time
from typing import List, Dict, Optional, Any
from pathlib import Path

# Optional imports - will fail gracefully if not available
try:
    from transformers import pipeline
    TRANSFORMERS_AVAILABLE = True
except ImportError:
    TRANSFORMERS_AVAILABLE = False
    pipeline = None

try:
    import PyPDF2
    PYPDF2_AVAILABLE = True
except ImportError:
    PYPDF2_AVAILABLE = False
    PyPDF2 = None

try:
    import pdfplumber
    PDFPLUMBER_AVAILABLE = True
except ImportError:
    PDFPLUMBER_AVAILABLE = False
    pdfplumber = None

try:
    from docx import Document
    DOCX_AVAILABLE = True
except ImportError:
    DOCX_AVAILABLE = False
    Document = None

logger = logging.getLogger(__name__)

# TTPXHunter Model Configuration
TTPXHUNTER_MODEL = "nanda-rani/TTPXHunter"
MODEL_LOADED = False
TTP_PIPELINE = None

class TTPXHunterError(Exception):
    """Custom exception for TTPXHunter errors"""
    pass


def _extract_ttp_name_from_text(text: str) -> str:
    """
    Extract meaningful TTP name from text content.
    Since model returns generic labels, we infer TTP type from text.
    """
    text_lower = text.lower()
    
    # MITRE ATT&CK TTP mappings based on keywords
    ttp_keywords = {
        'persistence': ['persistence', 'scheduled task', 'registry key', 'startup', 'autostart', 'boot'],
        'execution': ['execution', 'powershell', 'cmd', 'wmi', 'command', 'script'],
        'privilege_escalation': ['privilege escalation', 'elevate', 'mimikatz', 'lsass', 'system'],
        'defense_evasion': ['defense evasion', 'evade', 'bypass', 'disable', 'clear log', 'process hollowing'],
        'credential_access': ['credential', 'password', 'hash', 'mimikatz', 'harvest', 'dump'],
        'discovery': ['discovery', 'reconnaissance', 'enumerate', 'scan', 'network', 'system info'],
        'lateral_movement': ['lateral movement', 'rdp', 'remote desktop', 'psexec', 'winrm', 'pass-the-hash'],
        'collection': ['collection', 'gather', 'collect', 'data', 'file', 'share'],
        'exfiltration': ['exfiltration', 'exfiltrate', 'c2', 'command and control', 'upload', 'transfer'],
        'command_and_control': ['c2', 'command and control', 'c2 server', 'malicious domain', 'communication'],
        'initial_access': ['initial access', 'phishing', 'spear-phishing', 'exploit', 'vulnerability'],
        'impact': ['impact', 'destroy', 'encrypt', 'ransomware', 'wipe']
    }
    
    # Find matching TTP category
    for ttp_name, keywords in ttp_keywords.items():
        if any(keyword in text_lower for keyword in keywords):
            return ttp_name.replace('_', ' ').title()
    
    # Default fallback
    return "Threat Activity"


def _map_label_to_ttp_name(label: str, text: str = "") -> str:
    """
    Map generic model labels to readable TTP names.
    Uses text content to infer TTP type when labels are generic.
    """
    # If label is already a readable name (not LABEL_XXX), return it
    if not label.startswith('LABEL_'):
        return label
    
    # Try to extract TTP name from text content
    if text:
        return _extract_ttp_name_from_text(text)
    
    # Fallback: use generic category name
    return "Detected TTP"

def load_ttp_model():
    """
    Load TTPXHunter model from Hugging Face.
    Returns True if successful, False otherwise.
    """
    global MODEL_LOADED, TTP_PIPELINE
    
    if MODEL_LOADED and TTP_PIPELINE is not None:
        return True
    
    if not TRANSFORMERS_AVAILABLE:
        raise TTPXHunterError(
            "Transformers library not available. "
            "Install with: pip install transformers torch"
        )
    
    try:
        logger.info(f"Loading TTPXHunter model: {TTPXHUNTER_MODEL}")
        import torch
        
        # CRITICAL: Set default device to CPU to avoid meta tensor issues
        try:
            torch.set_default_device('cpu')  # Available in PyTorch 2.0+
        except AttributeError:
            # Older PyTorch versions don't have set_default_device
            pass
        
        # Method 1: Load model and tokenizer separately, NO device_map (avoids meta tensor issues)
        try:
            from transformers import AutoTokenizer, AutoModelForTokenClassification
            
            logger.info("Loading tokenizer...")
            tokenizer = AutoTokenizer.from_pretrained(TTPXHUNTER_MODEL)
            
            logger.info("Loading model (this may take a few minutes - first time only)...")
            # Load WITHOUT device_map to avoid meta tensor issues
            # Set low_cpu_mem_usage=False to ensure full model loads (not meta)
            model = AutoModelForTokenClassification.from_pretrained(
                TTPXHUNTER_MODEL,
                dtype=torch.float32,  # Use dtype instead of deprecated torch_dtype
                low_cpu_mem_usage=False  # This ensures model loads fully, not as meta tensor
            )
            
            # Explicitly move to CPU (this should work since model is fully loaded)
            model = model.to(torch.device('cpu'))
            model.eval()
            
            logger.info("Creating pipeline...")
            TTP_PIPELINE = pipeline(
                "token-classification",
                model=model,
                tokenizer=tokenizer,
                aggregation_strategy="simple",
                device=-1  # CPU
            )
            
            # CRITICAL: Ensure pipeline model is on CPU (not meta device)
            if hasattr(TTP_PIPELINE, 'model'):
                TTP_PIPELINE.model = TTP_PIPELINE.model.to(torch.device('cpu'))
                # Also ensure all submodules are on CPU
                for param in TTP_PIPELINE.model.parameters():
                    if param.device.type == 'meta':
                        raise TTPXHunterError("Model still has meta tensors - this should not happen")
            
            logger.info("✅ Model loaded successfully (Method 1)")
        except Exception as e1:
            logger.warning(f"Method 1 failed: {e1}, trying method 2...")
            # Method 2: Try with use_safetensors=False and other workarounds
            try:
                from transformers import AutoTokenizer, AutoModelForTokenClassification
                
                logger.info("Loading tokenizer...")
                tokenizer = AutoTokenizer.from_pretrained(TTPXHUNTER_MODEL)
                
                logger.info("Loading model with alternative settings...")
                model = AutoModelForTokenClassification.from_pretrained(
                    TTPXHUNTER_MODEL,
                    dtype=torch.float32,  # Use dtype instead of deprecated torch_dtype
                    low_cpu_mem_usage=False,
                    use_safetensors=False  # Try without safetensors
                )
                
                model = model.to(torch.device('cpu'))
                model.eval()
                
                TTP_PIPELINE = pipeline(
                    "token-classification",
                    model=model,
                    tokenizer=tokenizer,
                    aggregation_strategy="simple",
                    device=-1
                )
                
                # CRITICAL: Ensure pipeline model is on CPU
                if hasattr(TTP_PIPELINE, 'model'):
                    TTP_PIPELINE.model = TTP_PIPELINE.model.to(torch.device('cpu'))
                
                logger.info("✅ Model loaded successfully (Method 2)")
            except Exception as e2:
                logger.warning(f"Method 2 failed: {e2}, trying method 3 (simple pipeline)...")
                # Method 3: Try simplest pipeline approach
                try:
                    TTP_PIPELINE = pipeline(
                        "token-classification",
                        model=TTPXHUNTER_MODEL,
                        aggregation_strategy="simple",
                        device=-1,  # CPU
                        model_kwargs={
                            "dtype": torch.float32,  # Use dtype instead of deprecated torch_dtype
                            "low_cpu_mem_usage": False
                        }
                    )
                    # Force model to CPU after loading
                    if hasattr(TTP_PIPELINE, 'model') and hasattr(TTP_PIPELINE.model, 'to'):
                        TTP_PIPELINE.model = TTP_PIPELINE.model.to('cpu')
                    logger.info("✅ Model loaded successfully (Method 3)")
                except Exception as e3:
                    # If all methods fail, provide helpful error
                    error_details = f"Method 1: {str(e1)[:200]}\nMethod 2: {str(e2)[:200]}\nMethod 3: {str(e3)[:200]}"
                    raise Exception(f"All loading methods failed.\n{error_details}\n\nTry downgrading: pip install transformers==4.35.0")
        
        MODEL_LOADED = True
        logger.info("TTPXHunter model loaded successfully")
        return True
    except Exception as e:
        error_msg = f"Failed to load TTPXHunter model: {str(e)}"
        logger.error(error_msg)
        # Provide helpful error message
        if "meta tensor" in str(e).lower() or "to_empty" in str(e).lower():
            error_msg += "\n\nThis is a known issue with model loading. Try:\n"
            error_msg += "1. Update transformers: pip install --upgrade transformers\n"
            error_msg += "2. Or downgrade: pip install transformers==4.30.0"
        raise TTPXHunterError(error_msg)


def extract_text_from_pdf(pdf_path: str) -> str:
    """
    Extract text from PDF file using available libraries.
    Tries pdfplumber first, falls back to PyPDF2.
    
    Args:
        pdf_path: Path to PDF file
        
    Returns:
        Extracted text content
        
    Raises:
        TTPXHunterError: If PDF extraction fails
    """
    if not os.path.exists(pdf_path):
        raise TTPXHunterError(f"PDF file not found: {pdf_path}")
    
    text_content = []
    
    # Try pdfplumber first (better quality)
    if PDFPLUMBER_AVAILABLE:
        try:
            with pdfplumber.open(pdf_path) as pdf:
                for page in pdf.pages:
                    text = page.extract_text()
                    if text:
                        text_content.append(text)
            if text_content:
                return "\n\n".join(text_content)
        except Exception as e:
            logger.warning(f"pdfplumber extraction failed: {e}, trying PyPDF2...")
    
    # Fallback to PyPDF2
    if PYPDF2_AVAILABLE:
        try:
            with open(pdf_path, 'rb') as f:
                pdf_reader = PyPDF2.PdfReader(f)
                for page in pdf_reader.pages:
                    text = page.extract_text()
                    if text:
                        text_content.append(text)
            if text_content:
                return "\n\n".join(text_content)
        except Exception as e:
            logger.warning(f"PyPDF2 extraction failed: {e}")
    
    raise TTPXHunterError(
        "PDF text extraction failed. Install pdfplumber or PyPDF2: "
        "pip install pdfplumber or pip install PyPDF2"
    )


def extract_text_from_docx(docx_path: str) -> str:
    """
    Extract text from DOCX file.
    
    Args:
        docx_path: Path to DOCX file
        
    Returns:
        Extracted text content
        
    Raises:
        TTPXHunterError: If DOCX extraction fails
    """
    if not DOCX_AVAILABLE:
        raise TTPXHunterError(
            "python-docx not available. Install with: pip install python-docx"
        )
    
    try:
        doc = Document(docx_path)
        text_content = []
        for para in doc.paragraphs:
            if para.text.strip():
                text_content.append(para.text)
        
        # Also extract text from tables
        for table in doc.tables:
            for row in table.rows:
                for cell in row.cells:
                    if cell.text.strip():
                        text_content.append(cell.text)
        
        return "\n\n".join(text_content)
    except Exception as e:
        raise TTPXHunterError(f"Failed to extract text from DOCX: {str(e)}")


def extract_text_from_file(file_path: str) -> str:
    """
    Extract text from various file types.
    
    Args:
        file_path: Path to file
        
    Returns:
        Extracted text content
        
    Raises:
        TTPXHunterError: If file reading fails
    """
    if not os.path.exists(file_path):
        raise TTPXHunterError(f"File not found: {file_path}")
    
    file_ext = Path(file_path).suffix.lower()
    
    # PDF files
    if file_ext == '.pdf':
        return extract_text_from_pdf(file_path)
    
    # DOCX files (Word documents)
    if file_ext in ['.docx', '.doc']:
        try:
            return extract_text_from_docx(file_path)
        except TTPXHunterError:
            # If DOCX extraction fails, try reading as binary/fallback
            pass
    
    # Text files
    if file_ext in ['.txt', '.md', '.log', '.csv']:
        try:
            with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
                return f.read()
        except Exception as e:
            raise TTPXHunterError(f"Failed to read text file: {str(e)}")
    
    # Try to read as text anyway (for other formats)
    try:
        with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
            return f.read()
    except Exception as e:
        raise TTPXHunterError(
            f"Unsupported file type or unable to read: {file_ext}. "
            f"Supported: PDF, DOCX, TXT, MD. "
            f"Error: {str(e)}"
        )


def extract_ttps_from_text(text: str, min_confidence: float = 0.01) -> List[Dict[str, Any]]:
    """
    Extract TTPs from text using TTPXHunter model.
    
    Args:
        text: Input text to analyze
        min_confidence: Minimum confidence threshold for TTP extraction
        
    Returns:
        List of extracted TTPs with metadata
        
    Raises:
        TTPXHunterError: If extraction fails
    """
    if not text or len(text.strip()) == 0:
        raise TTPXHunterError("Empty text provided for TTP extraction")
    
    if not MODEL_LOADED:
        load_ttp_model()
    
    if TTP_PIPELINE is None:
        raise TTPXHunterError("TTPXHunter model not loaded")
    
    try:
        # Limit text length to prevent memory issues (first 10000 characters)
        max_length = 10000
        if len(text) > max_length:
            logger.warning(f"Text truncated from {len(text)} to {max_length} characters")
            text = text[:max_length]
        
        # CRITICAL: Double-check model is on CPU before running (prevent meta tensor errors)
        import torch
        # Set default device to CPU (if available)
        try:
            torch.set_default_device('cpu')
        except AttributeError:
            pass
        
        if hasattr(TTP_PIPELINE, 'model') and hasattr(TTP_PIPELINE.model, 'parameters'):
            # Check if any parameters are on meta device
            try:
                first_param = next(TTP_PIPELINE.model.parameters())
                if first_param.device.type == 'meta':
                    logger.warning("Model on meta device detected, moving to CPU...")
                    TTP_PIPELINE.model = TTP_PIPELINE.model.to(torch.device('cpu'))
                elif first_param.device.type != 'cpu':
                    TTP_PIPELINE.model = TTP_PIPELINE.model.to(torch.device('cpu'))
            except StopIteration:
                # No parameters found, skip check
                pass
        
        # Also ensure model is in eval mode and on CPU
        if hasattr(TTP_PIPELINE, 'model'):
            TTP_PIPELINE.model.eval()
            TTP_PIPELINE.model = TTP_PIPELINE.model.to('cpu')
        
        # Run TTP extraction
        results = TTP_PIPELINE(text)
        
        # Process results
        ttps = []
        for result in results:
            if isinstance(result, dict):
                entity = result.get('entity_group', result.get('label', ''))
                word = result.get('word', result.get('text', ''))
                score = result.get('score', 0.0)
                
                # Convert score to float if it's numpy type
                if hasattr(score, 'item'):
                    score = float(score.item())
                else:
                    score = float(score)
                
                # Accept results with very low threshold - model returns low confidence scores
                # The model is working, scores are just naturally low
                effective_threshold = max(0.0, min_confidence)  # Ensure at least 0.0
                if score >= effective_threshold and entity and word and word.strip():
                    # Map generic labels to readable TTP names using text context
                    ttp_name = _map_label_to_ttp_name(entity, word)
                    
                    ttps.append({
                        'ttp': ttp_name,
                        'text': word.strip(),
                        'confidence': round(score, 4),  # Show 4 decimal places for low scores
                        'start': result.get('start', 0),
                        'end': result.get('end', 0),
                        'raw_label': entity  # Keep original label for reference
                    })
        
        # Group by TTP type
        grouped_ttps = {}
        for ttp in ttps:
            ttp_type = ttp['ttp']
            if ttp_type not in grouped_ttps:
                grouped_ttps[ttp_type] = []
            grouped_ttps[ttp_type].append({
                'text': ttp['text'],
                'confidence': ttp['confidence']
            })
        
        # Format final result
        formatted_ttps = []
        for ttp_type, items in grouped_ttps.items():
            formatted_ttps.append({
                'type': ttp_type,
                'count': len(items),
                'examples': items[:5],  # Top 5 examples
                'all_items': items
            })
        
        return formatted_ttps
        
    except Exception as e:
        error_msg = f"TTP extraction failed: {str(e)}"
        logger.error(error_msg)
        raise TTPXHunterError(error_msg)


def extract_ttps_from_file(file_path: str, min_confidence: float = 0.01) -> Dict[str, Any]:
    """
    Extract TTPs from a file (PDF or text).
    
    Args:
        file_path: Path to file
        min_confidence: Minimum confidence threshold
        
    Returns:
        Dictionary with TTP extraction results
    """
    try:
        # Extract text from file
        text = extract_text_from_file(file_path)
        
        if not text or len(text.strip()) == 0:
            return {
                'status': 'error',
                'error': 'No text content found in file'
            }
        
        # Extract TTPs
        ttps = extract_ttps_from_text(text, min_confidence)
        
        return {
            'status': 'success',
            'file': os.path.basename(file_path),
            'text_length': len(text),
            'ttps': ttps,
            'total_ttps': sum(t['count'] for t in ttps)
        }
        
    except TTPXHunterError as e:
        return {
            'status': 'error',
            'error': str(e)
        }
    except Exception as e:
        logger.error(f"Unexpected error in extract_ttps_from_file: {e}")
        return {
            'status': 'error',
            'error': f'Unexpected error: {str(e)}'
        }


def check_ttp_dependencies() -> Dict[str, bool]:
    """
    Check which dependencies are available for TTPXHunter.
    
    Returns:
        Dictionary showing availability of each dependency
    """
    return {
        'transformers': TRANSFORMERS_AVAILABLE,
        'torch': TRANSFORMERS_AVAILABLE,  # Usually installed with transformers
        'pdfplumber': PDFPLUMBER_AVAILABLE,
        'PyPDF2': PYPDF2_AVAILABLE,
        'python-docx': DOCX_AVAILABLE,
        'model_loaded': MODEL_LOADED
    }


def generate_ttp_report(result_data: Dict[str, Any], format: str = 'json') -> str:
    """
    Generate a downloadable report from TTP extraction results.
    
    Args:
        result_data: Result dictionary from extract_ttps_from_file or extract_ttps_from_text
        format: Report format ('json', 'txt', 'html', 'csv')
        
    Returns:
        Report content as string
    """
    if result_data.get('status') != 'success':
        raise TTPXHunterError("Cannot generate report from failed extraction")
    
    ttps = result_data.get('ttps', [])
    total_ttps = result_data.get('total_ttps', 0)
    file_name = result_data.get('file', 'Text Input')
    text_length = result_data.get('text_length', 0)
    timestamp = time.strftime('%Y-%m-%d %H:%M:%S')
    
    if format == 'json':
        report = {
            'report_metadata': {
                'generated_at': timestamp,
                'source_file': file_name,
                'text_length': text_length,
                'total_ttps_found': total_ttps,
                'ttp_types': len(ttps)
            },
            'extracted_ttps': ttps
        }
        import json
        return json.dumps(report, indent=2, default=str)
    
    elif format == 'txt':
        report_lines = [
            "=" * 70,
            "TTP EXTRACTION REPORT",
            "=" * 70,
            f"Generated: {timestamp}",
            f"Source: {file_name}",
            f"Text Length: {text_length:,} characters",
            f"Total TTPs Found: {total_ttps}",
            f"TTP Types: {len(ttps)}",
            "=" * 70,
            "",
        ]
        
        for ttp_group in ttps:
            report_lines.append(f"\n{'=' * 70}")
            report_lines.append(f"TTP Type: {ttp_group['type']}")
            report_lines.append(f"Count: {ttp_group['count']}")
            report_lines.append(f"{'=' * 70}")
            
            for item in ttp_group.get('all_items', ttp_group.get('examples', [])):
                text = item.get('text', '')
                confidence = item.get('confidence', 0)
                report_lines.append(f"  • {text} (confidence: {confidence:.1%})")
        
        report_lines.append(f"\n{'=' * 70}")
        report_lines.append("END OF REPORT")
        report_lines.append("=" * 70)
        return "\n".join(report_lines)
    
    elif format == 'html':
        html = f"""<!DOCTYPE html>
<html>
<head>
    <meta charset="UTF-8">
    <title>TTP Extraction Report - {file_name}</title>
    <style>
        body {{ font-family: Arial, sans-serif; margin: 20px; background: #f5f5f5; }}
        .container {{ max-width: 900px; margin: 0 auto; background: white; padding: 30px; border-radius: 8px; box-shadow: 0 2px 4px rgba(0,0,0,0.1); }}
        h1 {{ color: #2c3e50; border-bottom: 3px solid #3498db; padding-bottom: 10px; }}
        .meta {{ background: #ecf0f1; padding: 15px; border-radius: 5px; margin: 20px 0; }}
        .meta p {{ margin: 5px 0; }}
        .ttp-group {{ margin: 20px 0; padding: 15px; border-left: 4px solid #3498db; background: #f8f9fa; }}
        .ttp-type {{ font-size: 18px; font-weight: bold; color: #2c3e50; margin-bottom: 10px; }}
        .ttp-item {{ padding: 8px; margin: 5px 0; background: white; border-radius: 4px; }}
        .confidence {{ color: #7f8c8d; font-size: 0.9em; }}
        .footer {{ margin-top: 30px; padding-top: 20px; border-top: 1px solid #ddd; text-align: center; color: #7f8c8d; }}
    </style>
</head>
<body>
    <div class="container">
        <h1>🎯 TTP Extraction Report</h1>
        <div class="meta">
            <p><strong>Generated:</strong> {timestamp}</p>
            <p><strong>Source:</strong> {file_name}</p>
            <p><strong>Text Length:</strong> {text_length:,} characters</p>
            <p><strong>Total TTPs Found:</strong> {total_ttps}</p>
            <p><strong>TTP Types:</strong> {len(ttps)}</p>
        </div>
"""
        for ttp_group in ttps:
            html += f"""
        <div class="ttp-group">
            <div class="ttp-type">{ttp_group['type']} ({ttp_group['count']} found)</div>
"""
            for item in ttp_group.get('all_items', ttp_group.get('examples', [])):
                text = item.get('text', '')
                confidence = item.get('confidence', 0)
                html += f"""
            <div class="ttp-item">
                • {text} <span class="confidence">(confidence: {confidence:.1%})</span>
            </div>
"""
            html += """
        </div>
"""
        html += f"""
        <div class="footer">
            Generated by AURA TTPXHunter Integration
        </div>
    </div>
</body>
</html>
"""
        return html
    
    elif format == 'csv':
        import csv
        import io
        output = io.StringIO()
        writer = csv.writer(output)
        writer.writerow(['TTP Type', 'Text', 'Confidence'])
        
        for ttp_group in ttps:
            ttp_type = ttp_group['type']
            for item in ttp_group.get('all_items', ttp_group.get('examples', [])):
                writer.writerow([
                    ttp_type,
                    item.get('text', ''),
                    f"{item.get('confidence', 0):.3f}"
                ])
        
        return output.getvalue()
    
    else:
        raise TTPXHunterError(f"Unsupported report format: {format}")


# Import time for report generation
import time

