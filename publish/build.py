"""
Собирает зашифрованную версию сайта для GitHub Pages.

    python build.py <папка_сайта> <папка_результата> <пароль> [подсказка]

В результат попадают только:
  index.html        — страница входа с паролем (без личных данных)
  data/site.bin     — зашифрованная страница и события
  data/*.bin        — зашифрованные фото и кружки (имена файлов случайные)
Шифрование: AES-256-GCM, ключ из пароля через PBKDF2-SHA256.
Нужна библиотека: pip install cryptography
"""
import json, os, re, secrets, shutil, sys, mimetypes, html
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives import hashes

ITERATIONS = 310000
HERE = os.path.dirname(os.path.abspath(__file__))


def normalize(pw: str) -> str:
    # регистр и пробелы по краям не важны
    return pw.strip().lower()


def derive(pw: str, salt: bytes) -> bytes:
    kdf = PBKDF2HMAC(algorithm=hashes.SHA256(), length=32, salt=salt, iterations=ITERATIONS)
    return kdf.derive(normalize(pw).encode("utf-8"))


def encrypt(key: bytes, data: bytes) -> bytes:
    iv = secrets.token_bytes(12)
    return iv + AESGCM(key).encrypt(iv, data, None)


def main():
    src, out, pw = sys.argv[1], sys.argv[2], sys.argv[3]
    hint = sys.argv[4] if len(sys.argv) > 4 else ""

    page = open(os.path.join(src, "index.html"), encoding="utf-8").read()
    events = open(os.path.join(src, "events.js"), encoding="utf-8").read()

    # события вставляем прямо в страницу
    tag = '<script src="events.js"></script>'
    if tag not in page:
        sys.exit("В index.html не найден " + tag)
    page = page.replace(tag, "<script>\n" + events.replace("</script", "<\\/script") + "\n</script>")

    # готовим папку результата (служебные файлы git не трогаем)
    os.makedirs(out, exist_ok=True)
    shutil.rmtree(os.path.join(out, "data"), ignore_errors=True)
    os.makedirs(os.path.join(out, "data"))

    salt = secrets.token_bytes(16)
    key = derive(pw, salt)

    # шифруем все фото и кружки, на которые ссылаются события
    refs = sorted(set(re.findall(r"""["']((?:photos|videos|clips)/[^"']+)["']""", events)))
    media = {}
    for path in refs:
        full = os.path.join(src, path)
        folder, fname = os.path.split(full)
        if not os.path.isdir(folder) or fname not in os.listdir(folder):
            # на GitHub регистр букв важен: 09.MOV и 09.mov — разные файлы
            print("  ! нет файла (проверь имя и регистр букв):", path)
            continue
        name = secrets.token_hex(8) + ".bin"
        with open(full, "rb") as f:
            blob = encrypt(key, f.read())
        with open(os.path.join(out, "data", name), "wb") as f:
            f.write(blob)
        mime = mimetypes.guess_type(path)[0] or "application/octet-stream"
        if path.lower().endswith((".mov", ".m4v")):
            mime = "video/mp4"  # так браузеры охотнее играют видео с iPhone
        media[path] = [name, mime]

    bundle = json.dumps({"html": page, "media": media}, ensure_ascii=False).encode("utf-8")
    with open(os.path.join(out, "data", "site.bin"), "wb") as f:
        f.write(encrypt(key, bundle))

    login = open(os.path.join(HERE, "login.html"), encoding="utf-8").read()
    login = (login.replace("__SALT__", salt.hex())
                  .replace("__ITER__", str(ITERATIONS))
                  .replace("__HINT__", html.escape(hint)))
    with open(os.path.join(out, "index.html"), "w", encoding="utf-8") as f:
        f.write(login)
    open(os.path.join(out, ".nojekyll"), "w").close()

    print(f"Готово: {len(media)} файлов зашифровано -> {out}")


if __name__ == "__main__":
    main()
