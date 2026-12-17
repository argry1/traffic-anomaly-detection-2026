import os
import uuid
import logging

from django.conf import settings
from django.shortcuts import render
from django.core.files.uploadedfile import UploadedFile

from .analyzer import analyze_file

logger = logging.getLogger(__name__)


def upload_traffic_file(request):
    if request.method == "POST":
        uploaded_file: UploadedFile = request.FILES.get("pcap")

        if not uploaded_file:
            return render(
                request,
                "main.html",
                {"error": "Файл не выбран"}
            )

        allowed_extensions = (".pcap", ".csv")

        if not uploaded_file.name.lower().endswith(allowed_extensions):
            return render(
                request,
                "main.html",
                {"error": "Поддерживаются только PCAP и CSV"}
            )

        MAX_SIZE = 500 * 1024 * 1024

        if uploaded_file.size > MAX_SIZE:
            return render(
                request,
                "main.html",
                {"error": "Файл слишком большой (макс. 500 МБ)"}
            )

        os.makedirs(settings.PCAP_WORK_DIR, exist_ok=True)

        extension = os.path.splitext(uploaded_file.name)[1].lower()
        safe_name = f"{uuid.uuid4().hex}{extension}"
        file_path = os.path.join(settings.PCAP_WORK_DIR, safe_name)

        try:
            with open(file_path, "wb+") as f:
                for chunk in uploaded_file.chunks():
                    f.write(chunk)

            result = analyze_file(file_path)

            if result.get("error"):
                return render(
                    request,
                    "main.html",
                    {"error": result["error"]}
                )

            return render(
                request,
                "main.html",
                {"result": result}
            )

        except Exception:
            logger.exception("Ошибка при загрузке или анализе файла")

            return render(
                request,
                "main.html",
                {"error": "Произошла ошибка при обработке файла"}
            )

        finally:
            if os.path.exists(file_path):
                try:
                    os.remove(file_path)
                except OSError:
                    logger.warning(
                        f"Не удалось удалить временный файл {file_path}"
                    )

    return render(request, "main.html")