import re

import httpx

from external_limits import read_response_limited


RUN_ID_PATTERN = re.compile(r"^[a-f0-9]{16}$")
MAX_BASHWS_RESPONSE_BYTES = 1024


def ambil_run_id() -> str:
    """Ambil ID tes Bash.ws dari server.

    Endpoint /id Bash.ws tidak lagi mengirim header CORS, jadi browser
    tidak bisa membacanya langsung dari origin NET-TOOL. ID ini hanya
    pengenal sesi; probe DNS dan pengambilan hasil tetap dilakukan
    browser pengguna agar resolver dan IP publik yang terdeteksi adalah
    milik pengguna, bukan server NET-TOOL.
    """
    try:
        with httpx.Client(
            timeout=5.0,
            trust_env=False,
            proxy=None,
            headers={"User-Agent": "python-net-tool"},
        ) as client:
            with client.stream("GET", "https://bash.ws/id") as response:
                response.raise_for_status()
                content = read_response_limited(
                    response, MAX_BASHWS_RESPONSE_BYTES
                )
    except (httpx.HTTPError, ValueError) as error:
        raise ValueError("Gagal mengambil sesi tes dari Bash.ws.") from error

    run_id = content.decode("ascii", "ignore").strip().lower()
    if not RUN_ID_PATTERN.fullmatch(run_id):
        raise ValueError("Bash.ws mengembalikan sesi tes yang tidak valid.")
    return run_id
