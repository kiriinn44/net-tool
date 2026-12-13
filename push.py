# KTP push.py | Script push Git | net-tool/push.py
# File apa: Menjalankan rangkaian git add, commit, pull, dan push.
# Fungsi: Memvalidasi pesan commit dan berhenti jika perintah Git gagal.
# Route: Tidak punya route; jalankan dengan python push.py dari folder repo.
# Konsep: Perintah Git dijalankan sebagai argumen terpisah, tanpa shell.
# Kalau error: Menampilkan output Git dan keluar dengan status gagal.
# Kapan edit: Ubah urutan atau perintah push di fungsi main().
# File berhubungan: repository Git dan tests/test_push.py.
import subprocess


def jalanin(perintah):
    try:
        hasil = subprocess.run(
            perintah,
            capture_output=True,
            text=True,
            check=True,
        )
    except FileNotFoundError:
        print("ERROR: Git tidak ditemukan. Pastikan Git terpasang dan ada di PATH.")
        return False
    except subprocess.CalledProcessError as e:
        if e.stdout:
            print(e.stdout, end="")
        if e.stderr:
            print(e.stderr, end="")
        print(f"ERROR: Perintah {' '.join(perintah)!r} gagal (kode {e.returncode}).")
        return False
    except OSError as e:
        print(f"ERROR: Perintah Git tidak bisa dijalankan: {e}")
        return False

    if hasil.stdout:
        print(hasil.stdout, end="")
    if hasil.stderr:
        print(hasil.stderr, end="")
    return True


def main():
    pesan = input("Pesan commit: ").strip()
    if not pesan:
        print("ERROR: Pesan commit tidak boleh kosong.")
        return 1

    perintah_git = [
        ["git", "add", "."],
        ["git", "commit", "-m", pesan],
        ["git", "pull", "--rebase", "origin", "main"],
        ["git", "push", "-u", "origin", "main"],
    ]
    for perintah in perintah_git:
        if not jalanin(perintah):
            return 1

    print("PUSH SELESAI...")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
