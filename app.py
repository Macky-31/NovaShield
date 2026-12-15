
from flask import Flask, render_template, request, jsonify
import os
import hashlib
import requests
import time
from dotenv import load_dotenv

# ============================================================
# NOVASHIELD
# Hybrid File Integrity & Trojan Verification System
# ============================================================

load_dotenv()

app = Flask(__name__)

VT_API_KEY = os.getenv("VT_API_KEY")
VT_BASE_URL = "https://www.virustotal.com/api/v3"

MAX_FILE_SIZE = 32 * 1024 * 1024

# ============================================================
# HOME
# ============================================================

@app.route("/")
def home():
    return render_template("index.html")


# ============================================================
# API STATUS
# ============================================================

@app.route("/api-status")
def api_status():

    if VT_API_KEY:
        return jsonify({
            "success": True,
            "message": "VirusTotal API is configured."
        })

    return jsonify({
        "success": False,
        "message": "VirusTotal API key is missing."
    }), 500


# ============================================================
# SECURITY VERDICT
# ============================================================

def calculate_verdict(stats):

    malicious = int(stats.get("malicious", 0))
    suspicious = int(stats.get("suspicious", 0))

    if malicious > 0:
        return "MALICIOUS"

    if suspicious > 0:
        return "SUSPICIOUS"

    return "CLEAN"


# ============================================================
# FORMAT ENGINE RESULTS
# ============================================================

def format_engine_results(results):

    formatted = {}

    if not results:
        return formatted

    for engine_key, engine in results.items():

        if not isinstance(engine, dict):
            continue

        formatted[engine_key] = {

            "engine_name":
                engine.get(
                    "engine_name",
                    engine_key
                ),

            "category":
                engine.get(
                    "category",
                    "undetected"
                ),

            "result":
                engine.get(
                    "result"
                ),

            "method":
                engine.get(
                    "method"
                ),

            "version":
                engine.get(
                    "engine_version"
                ),

            "update":
                engine.get(
                    "engine_update"
                )
        }

    return formatted


# ============================================================
# CREATE COMPLETE RESPONSE
# ============================================================

def build_scan_response(
    filename,
    file_size,
    file_hash,
    stats,
    engines,
    analysis_id=None
):

    malicious = int(
        stats.get("malicious", 0)
    )

    suspicious = int(
        stats.get("suspicious", 0)
    )

    harmless = int(
        stats.get("harmless", 0)
    )

    undetected = int(
        stats.get("undetected", 0)
    )

    timeout = int(
        stats.get("timeout", 0)
    )

    failure = int(
        stats.get("failure", 0)
    )

    total = (
        malicious
        + suspicious
        + harmless
        + undetected
        + timeout
        + failure
    )

    return {

        "success": True,

        "found": True,

        "pending": False,

        "filename": filename,

        "size": file_size,

        "sha256": file_hash,

        "verdict":
            calculate_verdict(stats),

        "malicious":
            malicious,

        "suspicious":
            suspicious,

        "harmless":
            harmless,

        "undetected":
            undetected,

        "timeout":
            timeout,

        "failure":
            failure,

        "total":
            total,

        "engines":
            format_engine_results(engines),

        "analysis_id":
            analysis_id
    }


# ============================================================
# FILE SCAN
# ============================================================

@app.route(
    "/scan-file",
    methods=["POST"]
)
def scan_file():

    # --------------------------------------------------------
    # API KEY
    # --------------------------------------------------------

    if not VT_API_KEY:

        return jsonify({

            "success": False,

            "error":
                "VirusTotal API key is not configured."

        }), 500


    # --------------------------------------------------------
    # FILE
    # --------------------------------------------------------

    if "file" not in request.files:

        return jsonify({

            "success": False,

            "error":
                "No file was uploaded."

        }), 400


    file = request.files["file"]


    if file.filename == "":

        return jsonify({

            "success": False,

            "error":
                "No file was selected."

        }), 400


    # --------------------------------------------------------
    # READ FILE
    # --------------------------------------------------------

    file_data = file.read()

    file_size = len(file_data)


    if file_size == 0:

        return jsonify({

            "success": False,

            "error":
                "The selected file is empty."

        }), 400


    if file_size > MAX_FILE_SIZE:

        return jsonify({

            "success": False,

            "error":
                "File is larger than 32 MB."

        }), 413


    # --------------------------------------------------------
    # SHA-256
    # --------------------------------------------------------

    file_hash = hashlib.sha256(
        file_data
    ).hexdigest()


    headers = {

        "x-apikey":
            VT_API_KEY,

        "Accept":
            "application/json"

    }


    # ========================================================
    # CHECK HASH FIRST
    # ========================================================

    try:

        response = requests.get(

            f"{VT_BASE_URL}/files/{file_hash}",

            headers=headers,

            timeout=30

        )

    except requests.RequestException as error:

        print(
            "VirusTotal connection error:",
            error
        )

        return jsonify({

            "success": False,

            "error":
                "Could not connect to VirusTotal."

        }), 502


    # ========================================================
    # KNOWN FILE
    # ========================================================

    if response.status_code == 200:

        try:

            data = response.json()

            attributes = (
                data["data"]["attributes"]
            )

        except Exception as error:

            print(
                "VirusTotal JSON error:",
                error
            )

            return jsonify({

                "success": False,

                "error":
                    "Invalid response from VirusTotal."

            }), 502


        stats = attributes.get(

            "last_analysis_stats",

            {}

        )


        engines = attributes.get(

            "last_analysis_results",

            {}

        )


        result = build_scan_response(

            filename=file.filename,

            file_size=file_size,

            file_hash=file_hash,

            stats=stats,

            engines=engines

        )


        return jsonify(result)


    # ========================================================
    # UNKNOWN FILE
    # UPLOAD TO VIRUSTOTAL
    # ========================================================

    if response.status_code == 404:

        try:

            upload_response = requests.post(

                f"{VT_BASE_URL}/files",

                headers=headers,

                files={

                    "file": (

                        file.filename,

                        file_data

                    )

                },

                timeout=120

            )

        except requests.RequestException as error:

            print(
                "VirusTotal upload error:",
                error
            )

            return jsonify({

                "success": False,

                "error":
                    "Could not upload the file to VirusTotal."

            }), 502


        # ----------------------------------------------------
        # UPLOAD SUCCESS
        # ----------------------------------------------------

        if upload_response.status_code in (
            200,
            201
        ):

            try:

                upload_data = (
                    upload_response.json()
                )

                analysis_id = (
                    upload_data["data"]["id"]
                )

            except Exception as error:

                print(
                    "Upload JSON error:",
                    error
                )

                return jsonify({

                    "success": False,

                    "error":
                        "Invalid VirusTotal upload response."

                }), 502


            # =================================================
            # WAIT FOR ANALYSIS
            # =================================================

            for attempt in range(12):

                time.sleep(5)


                try:

                    analysis_response = (
                        requests.get(

                            f"{VT_BASE_URL}/analyses/{analysis_id}",

                            headers=headers,

                            timeout=30

                        )
                    )

                except requests.RequestException:

                    continue


                if analysis_response.status_code != 200:

                    continue


                try:

                    analysis_data = (
                        analysis_response.json()
                    )

                    attributes = (
                        analysis_data[
                            "data"
                        ][
                            "attributes"
                        ]
                    )

                except Exception:

                    continue


                status = attributes.get(
                    "status"
                )


                print(
                    "VirusTotal status:",
                    status
                )


                # --------------------------------------------
                # COMPLETE
                # --------------------------------------------

                if status == "completed":

                    stats = attributes.get(

                        "stats",

                        {}

                    )


                    engines = attributes.get(

                        "results",

                        {}

                    )


                    result = build_scan_response(

                        filename=file.filename,

                        file_size=file_size,

                        file_hash=file_hash,

                        stats=stats,

                        engines=engines,

                        analysis_id=analysis_id

                    )


                    return jsonify(result)


            # =================================================
            # STILL ANALYZING
            # =================================================

            return jsonify({

                "success": True,

                "found": False,

                "pending": True,

                "filename":
                    file.filename,

                "size":
                    file_size,

                "sha256":
                    file_hash,

                "analysis_id":
                    analysis_id,

                "message":
                    "VirusTotal is still analyzing this file."

            })


        # ----------------------------------------------------
        # API KEY ERROR
        # ----------------------------------------------------

        if upload_response.status_code in (
            401,
            403
        ):

            return jsonify({

                "success": False,

                "error":
                    "VirusTotal rejected the API key."

            }), upload_response.status_code


        # ----------------------------------------------------
        # RATE LIMIT
        # ----------------------------------------------------

        if upload_response.status_code == 429:

            return jsonify({

                "success": False,

                "error":
                    "VirusTotal API rate limit reached."

            }), 429


        return jsonify({

            "success": False,

            "error":
                f"VirusTotal upload failed: HTTP {upload_response.status_code}"

        }), upload_response.status_code


    # ========================================================
    # OTHER ERROR
    # ========================================================

    return jsonify({

        "success": False,

        "error":
            f"VirusTotal returned HTTP {response.status_code}."

    }), response.status_code


def get_url_analysis(analysis_id, max_attempts=6, delay_seconds=2):
    headers = {
        "x-apikey": VT_API_KEY,
        "Accept": "application/json",
    }

    last_status = "pending"
    stats = {}
    engines = {}

    for _ in range(max_attempts):
        try:
            resp = requests.get(
                f"{VT_BASE_URL}/analyses/{analysis_id}",
                headers=headers,
                timeout=30,
            )
        except requests.RequestException:
            return {
                "status": "error",
                "message": "Could not fetch URL analysis from VirusTotal.",
            }

        if resp.status_code != 200:
            return {
                "status": "error",
                "message": f"VirusTotal analysis returned HTTP {resp.status_code}.",
            }

        payload = resp.json()
        attributes = (
            payload.get("data", {}).get("attributes", {})
        )
        vt_status = str(attributes.get("status", "")).lower()
        stats = attributes.get("stats") or {}
        engines = attributes.get("results") or {}

        if vt_status == "completed":
            malicious = int(stats.get("malicious", 0) or 0)
            suspicious = int(stats.get("suspicious", 0) or 0)
            harmless = int(stats.get("harmless", 0) or 0)
            undetected = int(stats.get("undetected", 0) or 0)
            timeout = int(stats.get("timeout", 0) or 0)
            failure = int(stats.get("failure", 0) or 0)
            total = malicious + suspicious + harmless + undetected + timeout + failure

            if malicious >= 1:
                status_label = "malicious"
            elif suspicious >= 1:
                status_label = "suspicious"
            else:
                status_label = "no_detections"

            return {
                "status": status_label,
                "malicious": malicious,
                "suspicious": suspicious,
                "harmless": harmless,
                "undetected": undetected,
                "timeout": timeout,
                "failure": failure,
                "total": total,
                "engines": engines,
            }

        last_status = vt_status or "pending"
        time.sleep(delay_seconds)

    return {
        "status": "pending",
        "vt_status": last_status,
        "malicious": int(stats.get("malicious", 0) or 0),
        "suspicious": int(stats.get("suspicious", 0) or 0),
        "harmless": int(stats.get("harmless", 0) or 0),
        "undetected": int(stats.get("undetected", 0) or 0),
        "timeout": int(stats.get("timeout", 0) or 0),
        "failure": int(stats.get("failure", 0) or 0),
        "engines": engines,
        "message": "VirusTotal is still analyzing this URL.",
    }

# ============================================================
# URL SCAN
# ============================================================

@app.route(
    "/scan-url",
    methods=["POST"]
)
def scan_url():

    if not VT_API_KEY:

        return jsonify({

            "success": False,

            "error":
                "VirusTotal API key is not configured."

        }), 500


    data = request.get_json(
        silent=True
    )


    if not data:

        return jsonify({

            "success": False,

            "error":
                "Invalid request."

        }), 400


    url = str(
        data.get("url", "")
    ).strip()


    if not url:

        return jsonify({

            "success": False,

            "error":
                "No URL was provided."

        }), 400


    headers = {

        "x-apikey":
            VT_API_KEY,

        "Accept":
            "application/json"

    }


    try:

        response = requests.post(

            f"{VT_BASE_URL}/urls",

            headers=headers,

            data={
                "url": url
            },

            timeout=30

        )

    except requests.RequestException:

        return jsonify({

            "success": False,

            "error":
                "Could not connect to VirusTotal."

        }), 502


    if response.status_code in (
        200,
        201
    ):

        try:

            result = response.json()

            analysis_id = (
                result["data"]["id"]
            )

        except Exception:

            return jsonify({

                "success": False,

                "error":
                    "Invalid VirusTotal response."

            }), 502


        
        analysis_result = get_url_analysis(analysis_id)

        return jsonify({
                "success": True,
                "url": url,
                "analysis_id": analysis_id,
                "result": analysis_result
})



    if response.status_code in (
        401,
        403
    ):

        return jsonify({

            "success": False,

            "error":
                "VirusTotal rejected the API key."

        }), response.status_code


    if response.status_code == 429:

        return jsonify({

            "success": False,

            "error":
                "VirusTotal API rate limit reached."

        }), 429


    return jsonify({

        "success": False,

        "error":
            f"VirusTotal returned HTTP {response.status_code}."

    }), response.status_code


@app.route("/")
def index():
    return render_template("index.html")


# ============================================================
# RUN FLASK SERVER
# ============================================================

if __name__ == "__main__":
    app.run(
        host="127.0.0.1",
        port=5000,
        debug=True
    )
