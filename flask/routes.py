from __future__ import annotations

from pathlib import Path

from flask import Blueprint, flash, redirect, render_template, request, send_file, url_for
from werkzeug.utils import secure_filename

from pki_paths import FLASK_UPLOAD_DIR, INTERMEDIATE_CA_DIR, PROJECT_ROOT, ROOT_CA_DIR, LEAF_DIR
from pki_service import (
    certificates,
    generate_crl,
    generate_intermediate_ca,
    generate_leaf_certificate,
    generate_root_ca,
    project_status,
    revoke_certificate,
    verify_certificate_chain,
)
from storage import get_certificate_by_id

pki_bp = Blueprint("pki", __name__)


def _save_upload(upload, prefix: str) -> Path:
    filename = secure_filename(upload.filename or "upload.pem")
    target = FLASK_UPLOAD_DIR / f"{prefix}_{filename}"
    upload.save(target)
    return target


@pki_bp.get("/")
def dashboard() -> str:
    return render_template(
        "dashboard.html",
        status=project_status(),
        records=certificates(),
    )


@pki_bp.post("/ca/root/generate")
def root_generate():
    try:
        result = generate_root_ca()
        flash(result["message"], "success")
    except Exception as exc:
        flash(str(exc), "danger")
    return redirect(url_for("pki.dashboard"))


@pki_bp.post("/ca/intermediate/generate")
def intermediate_generate():
    try:
        result = generate_intermediate_ca()
        flash(result["message"], "success")
    except Exception as exc:
        flash(str(exc), "danger")
    return redirect(url_for("pki.dashboard"))


@pki_bp.route("/csr", methods=["GET", "POST"])
def csr_page():
    if request.method == "POST":
        common_name = request.form.get("common_name", "").strip()
        cert_type = request.form.get("cert_type", "server").strip()
        if not common_name:
            flash("Common Name is required.", "danger")
            return redirect(url_for("pki.csr_page"))
        try:
            result = generate_leaf_certificate(common_name, cert_type)
            flash(result["message"], "success")
            return redirect(url_for("pki.certificates_page"))
        except Exception as exc:
            flash(str(exc), "danger")
    return render_template("csr.html", status=project_status())


@pki_bp.get("/certificates")
def certificates_page():
    return render_template("certificates.html", records=certificates(), status=project_status())


@pki_bp.post("/certificates/<int:record_id>/revoke")
def revoke_page(record_id: int):
    try:
        result = revoke_certificate(record_id)
        flash(result["message"], "warning")
    except Exception as exc:
        flash(str(exc), "danger")
    return redirect(url_for("pki.certificates_page"))


@pki_bp.post("/crl/generate")
def crl_generate():
    try:
        result = generate_crl()
        flash(result["message"], "success")
    except Exception as exc:
        flash(str(exc), "danger")
    return redirect(url_for("pki.dashboard"))


@pki_bp.route("/verify", methods=["GET", "POST"])
def verify_page():
    result = None
    if request.method == "POST":
        cert_upload = request.files.get("certificate_file")
        chain_upload = request.files.get("chain_file")
        if cert_upload is None or not cert_upload.filename:
            flash("Please select a certificate file.", "danger")
            return redirect(url_for("pki.verify_page"))

        cert_path = _save_upload(cert_upload, "cert")
        chain_path = None
        if chain_upload is not None and chain_upload.filename:
            chain_path = _save_upload(chain_upload, "chain")
        else:
            fallback_chain = INTERMEDIATE_CA_DIR / "certs" / "ca-chain.cert.pem"
            if fallback_chain.exists():
                chain_path = fallback_chain
            else:
                chain_path = ROOT_CA_DIR / "certs" / "root.cert.pem"

        result = verify_certificate_chain(cert_path, chain_path)
        if result["ok"]:
            flash("Certificate verification OK.", "success")
        else:
            flash("Certificate verification FAILED.", "danger")

    return render_template("verify.html", result=result, status=project_status())


@pki_bp.get("/download/<path:relative_path>")
def download_file(relative_path: str):
    requested_path = (PROJECT_ROOT / relative_path).resolve()
    if PROJECT_ROOT not in requested_path.parents and requested_path != PROJECT_ROOT:
        flash("Invalid download path.", "danger")
        return redirect(url_for("pki.dashboard"))
    if not requested_path.exists():
        flash("File not found.", "danger")
        return redirect(url_for("pki.dashboard"))
    return send_file(requested_path, as_attachment=True)
