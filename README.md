# Flipper Ultra Entropy

[![CI](https://github.com/jfoboss/flipper-ultra-entropy/actions/workflows/ci.yml/badge.svg)](https://github.com/jfoboss/flipper-ultra-entropy/actions/workflows/ci.yml)

Генератор аппаратной энтропии на Flipper Zero. Собирает шум из независимых физических источников, проверяет их на лету по NIST SP 800-90B, смешивает в пул SHA-256 и выдаёт случайные байты по USB или в файл на SD-карте.

**Статус:** этап M1 — работает на голом Flipper, без плат расширения. Код собран под SDK 1.5.1 и проверен тестами на компьютере; на устройстве ещё не запускался. Архитектура и план: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

## Что умеет сейчас (M1)

| | |
|---|---|
| **Источники** | Встроенный генератор STM32WB55 (кредит 0,5 бита на бит) и джиттер счётчика тактов процессора (подмешивается без кредита) |
| **Проверка источников** | Тест повторов и тест доли по SP 800-90B, тест на старте (1024 отсчёта), повтор через 10 с после сбоя, отключение после трёх сбоев подряд |
| **Пул** | SHA-256: блок в 256 бит выдаётся, только когда набралось ≥ 320 бит энтропии |
| **Режимы** | **TRNG** — байты прямо из блоков пула. **DRBG** — HMAC_DRBG (SP 800-90A), перезасев из пула |
| **Выходы** | Поток по USB (второй виртуальный COM-порт, командная строка Flipper и qFlipper продолжают работать) или файл 1 / 16 / 128 МБ на SD-карте |
| **Самопроверка** | При запуске: SHA-256, HMAC, HMAC_DRBG по векторам NIST и пороги тестов исправности. При сбое выход заблокирован |

Позже: шум эфира CC1101, шум АЦП, ИК, счётчик Гейгера и Wi-Fi плата на ESP32-S2 (опционально), пароли и кубики на экране. Подробно — в [плане по этапам](docs/ARCHITECTURE.md#11-этапы).

## Экран

<img src="docs/screenshots/sheet.png" width="768" alt="Экраны приложения">

Сверху — состояние источников (`START` — идёт тест на старте, `OK`, `FAIL` — ждёт повтора, `OFF` — отключён) и сколько энтропии в пуле. Ниже — выход и режим, внизу — состояние.

| Кнопки | |
|---|---|
| ▲▼ | выбрать строку |
| ◀▶ | выход: USB / SD 1 МБ / SD 16 МБ / SD 128 МБ; режим: TRNG / DRBG |
| OK | старт / стоп |
| Back | стоп, в простое — выход; долгое нажатие — выход всегда |

## Установка

Скачайте `.fap` из [последнего релиза](https://github.com/jfoboss/flipper-ultra-entropy/releases/latest) и положите его через qFlipper в `SD Card/apps/Tools/`. Или соберите сами (ниже).

## Поток по USB

1. Выберите **Out: USB stream** и нажмите OK. Flipper переключит USB в режим двух COM-портов: первый остаётся командной строкой, второй — поток случайных байт.
2. Откройте второй порт на компьютере. Пока порт не открыт, на экране `USB: open the port`. Если программа открыла порт, но не читает, — `USB: host paused`.

### Linux

Правило udev даёт порту постоянное имя `/dev/flipper-ultra-entropy` и сырой режим:

```bash
sudo cp host/99-flipper-ultra-entropy.rules /etc/udev/rules.d/
```

```bash
sudo udevadm control --reload-rules && sudo udevadm trigger
```

Без правила это обычно `/dev/ttyACM1`.

Проверить поток (скорость, баланс бит, χ²):

```bash
python3 host/ue_reader.py /dev/flipper-ultra-entropy stats
```

Сохранить 16 МБ для внешних тестов:

```bash
python3 host/ue_reader.py /dev/flipper-ultra-entropy dump random.bin -n 16777216
```

Подмешивать в `/dev/random` по 64 байта раз в секунду, без учёта энтропии:

```bash
python3 host/ue_reader.py /dev/flipper-ultra-entropy feed
```

С учётом энтропии (нужен root). Выход TRNG по замыслу несёт 8 бит на байт, но разумнее учитывать с запасом, например 4:

```bash
sudo python3 host/ue_reader.py /dev/flipper-ultra-entropy feed --credit 4
```

Вместо утилиты можно использовать `rngd` из rng-tools: `rngd -r /dev/flipper-ultra-entropy` (синтаксис зависит от версии rng-tools, сверьтесь с `man rngd`).

### macOS

Поток — второй из портов `/dev/cu.usbmodemflip_*`. Команды `stats` и `dump` работают так же, `feed` — только на Linux.

## Файл на SD-карте

Выберите **Out: SD 1 MB**, **16 MB** или **128 MB** и нажмите OK. Файл `random_ГГГГММДД_ЧЧММСС.bin` появится в `SD Card/apps_data/ultra_entropy/`. Когда файл готов, Flipper подаёт сигнал.

## Сборка

```bash
pip install ufbt
```

```bash
ufbt update --channel=release
```

```bash
ufbt
```

Готовый файл: `dist/ultra_entropy.fap`. Запустить на подключённом Flipper:

```bash
ufbt launch
```

## Тесты

Всё, что не трогает железо (SHA-256, HMAC, HMAC_DRBG, тесты исправности, пул, генератор), — чистый C в `core/` и тестируется на компьютере с ASan и UBSan:

```bash
make test
```

- SHA-256 и HMAC — векторы FIPS 180-2 и RFC 4231;
- HMAC_DRBG — 64 вектора NIST CAVP (`tests/drbg_vectors.h` генерируется скриптом `tests/gen_drbg_vectors.py` из `HMAC_DRBG.rsp`);
- пороги тестов исправности сверены с точным расчётом (совпадают с таблицей SP 800-90B);
- сторож источника, учёт энтропии в пуле, режимы генератора, χ² на 1 МБ выхода.

Экраны рисуются на компьютере той же библиотекой u8g2 и шрифтами, что и в прошивке:

```bash
make screens
```

Картинки — в `build/screens/`. В CI они прикладываются к каждому PR.

## Связанные проекты

Эмулятор экранов, CI и релизы взяты из [Atomic Oracle](https://github.com/jfoboss/flipper-atomic-oracle); оттуда же на этапе M3 придёт работа с платой Гейгера.

## Лицензия

MIT
