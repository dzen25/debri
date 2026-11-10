# Psych Ward OS — RPi4: инструкции по сборке

Все команды сборки и настройки хост-окружения для порта на Raspberry Pi 4 — в одном месте. Зачем и почему — в [README.md](../README.md) и [ROADMAP.md](ROADMAP.md); здесь только команды. **Разделы идут в порядке выполнения на новой машине** — сверху вниз.

---

<details>
<summary><b>⚙️ Зависимости хоста</b></summary>

### Базовые пакеты (общие с веткой `main`)

Нужно Linux-окружение (рекомендуется Ubuntu 22.04/24.04):

```bash
sudo apt update
sudo apt install -y build-essential git cmake ninja-build \
    gcc-aarch64-linux-gnu g++-aarch64-linux-gnu \
    qemu-system-arm python3-venv python3-pip dosfstools \
    netcat-openbsd tcpdump
```

### Пакеты, специфичные для порта на RPi4

```bash
sudo apt install -y device-tree-compiler u-boot-tools minicom openssl
```

- `device-tree-compiler` — `dtc`/`fdtdump`, декомпиляция `.dtb` → `.dts`, проверка встроенного ключа (Фаза 2, Фаза 13).
- `u-boot-tools` — `mkimage`, FIT-подпись загрузочного образа (Фаза 13).
- `minicom` (или `screen`/`picocom`) — serial-консоль к плате через USB-UART переходник.
- `openssl` — генерация RSA-ключа подписи загрузочного образа (Фаза 13). Обычно уже стоит в системе, но лучше не полагаться на это.

Репозиторий `repo` (Google) — нужен для `repo sync` (см. ниже), общий инструмент и для этого репозитория, и (отдельно) для тестовой прошивки — [load_chain_test/INSTRUCTIONS.md](../load_chain_test/INSTRUCTIONS.md):

```bash
mkdir -p ~/.bin && curl https://storage.googleapis.com/git-repo-downloads/repo > ~/.bin/repo
chmod a+x ~/.bin/repo
export PATH=~/.bin:$PATH
```

### Клонирование проекта и виртуальное окружение

```bash
git clone https://github.com/dzen25/psych-ward-os.git
cd psych-ward-os
git checkout RPi4
#или
git clone https://github.com/dzen25/psych-ward-os/tree/RPi4
cd psych-ward-os

repo init -u https://github.com/seL4/sel4test-manifest.git && repo sync

python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

`repo sync` здесь обязателен, а не опционален для «сначала попробовать hello-world» — `init-build.sh` (используется и hello-world-, и основной сборкой ниже) сам является симлинком на `tools/seL4/cmake-tool/init-build.sh`, а `projects/sel4test/settings.cmake` напрямую ссылается на `tools/seL4`, `tools/nanopb`, `tools/opensbi`. Без `repo sync` эти папки пустые/отсутствуют, и `../init-build.sh` — битый симлинк, сборка (любая) не запустится.

`.venv/` — прямо в корне репозитория (в `.gitignore`, не коммитится). `build_and_sign.sh` активирует его сам, если он есть — руками `source .venv/bin/activate` нужно только при работе напрямую с `ninja`/`init-build.sh` в обход скрипта.

</details>

---

<details>
<summary><b>🚀 Пайплайны — коротко, весь путь целиком</b></summary>

Три шага, по порядку. Ниже — только команды; зачем каждая нужна и какие узлы за ней стоят — в соответствующих разделах дальше по файлу.

```bash
./setup_uboot_secure_boot.sh   # 1. ОДИН РАЗ (заново — только при смене .fit-signing-key/ или конфига U-Boot)
./build_and_sign.sh            # 2. КАЖДЫЙ билд — ninja + подпись + раскладка в load_chain/
./flash.sh -br                 # 3. На отдельной машине с картой (projects/sel4test/apps/sel4test-driver/src/rt/) — прошивка обеих партиций
```

- Оба скрипта в корне репозитория (`setup_uboot_secure_boot.sh`/`build_and_sign.sh`) **самовосстанавливающие** — если `load_chain/` отсутствует целиком (свежий клон) или урезана, оба сами создадут нужные подпапки (`mkdir -p`) при следующем запуске, руками ничего готовить не надо.
- `load_chain/` — **в `.gitignore`, не коммитится** (собирается заново из `build-rpi4/` каждым запуском `build_and_sign.sh`). Внутри — два подкаталога, 1:1 с партициями SD-карты (см. «💾 Подготовка SD-карты» ниже):
  - `load_chain/BOOT/` — FAT32-партиция (`start4.elf`, `fixup4.dat`, `config.txt`, `bcm2711-rpi-4-b.dtb`, `overlays/`, `u-boot.bin`, `boot.itb`). `u-boot.bin` кладёт `setup_uboot_secure_boot.sh`, `boot.itb` — `build_and_sign.sh` (шаг `[6/6]`, при каждой сборке); остальное (`start4.elf`/`fixup4.dat`/`config.txt`/`bcm2711-rpi-4-b.dtb`/`overlays/`) — статичные файлы прошивки RPi4, ни один скрипт их не генерирует, кладутся туда вручную один раз (взять из офиц. `raspberrypi/firmware/boot`, см. «💾 Подготовка SD-карты»).
  - `load_chain/RPI/` — exFAT-партиция (`bin/`, `sbin/` (+ `sbin/tests/`), `etc/`, `conf/`, `service/`, `root/`) — целиком собирается `build_and_sign.sh` при каждом запуске.
- `rt/flash.sh` (на отдельной машине, где физически смонтирована SD-карта — обычно macOS, `projects/sel4test/apps/sel4test-driver/src/rt/`) синхронизирует эти же два подкаталога на партиции `BOOT`/`RPI` по rsync через SSH (`BOOT_ITEMS`/`RPI_ITEMS` внутри скрипта уже знают про подкаталоги) — этот файл не запускается и не собирается на сборочной машине, только читается по SSH.
</details>

---

<details>
<summary><b>🔨 Тестовая прошивка (sel4test hello-world, Фаза 1.3)</b></summary>

Полностью отдельный, самодостаточный цикл (свой repo sync, свой venv, своя сборка U-Boot без Фазы 13, своя разметка карты) — специально вынесен из этого файла, чтобы не путаться с основной прошивкой ниже. Всё — от зависимостей до проверки на живом железе — в [load_chain_test/INSTRUCTIONS.md](../load_chain_test/INSTRUCTIONS.md).

Необязательный, но рекомендуемый шаг: если этот образ (от seL4 Foundation, без единой строчки кода `psych-ward-os`) не грузится на вашем железе/карте/проводах — проблема гарантированно в тулчейне, а не в шагах ниже. Дальше можно сразу перейти к следующему разделу.

</details>

---

Дальнейшие пункты это описание каждого процесса из `Пайплайны — коротко, весь путь целиком`. Дальше идти не обязательно если текущий процесс вас устраивает.

---

<details>
<summary><b>🔨 Сборка U-Boot (с проверкой подписи — Фаза 13)</b></summary>

Голый `rpi_4_defconfig` сюда больше не годится как есть — с Фазы 13 (см. [ROADMAP.md](ROADMAP.md)) сам U-Boot проверяет RSA/FIT-подпись загрузочного образа перед запуском, и это требует нескольких опций конфига поверх дефолта, плюс своей boot-команды (отдельный `boot.scr` на карте больше не используется), плюс встраивания публичного ключа.

### Быстрый способ (рекомендуется)

```bash
./setup_uboot_secure_boot.sh
```

Один скрипт в корне репозитория (запускать ОДИН РАЗ, до первого `build_and_sign.sh`; заново — только при смене `.fit-signing-key/` или конфига U-Boot): сгенерирует `.fit-signing-key/`, если его ещё нет; клонирует `~/u-boot`, если его ещё нет (переопределить путь — переменная `UBOOT_DIR`); применит патч `tools/boot_fit/rpi_merge_signature.patch` (идемпотентно — определяет, применён ли уже); настроит конфиг с нуля при каждом запуске (предсказуемее, чем копить правки); соберёт дважды (первый проход даёт "пустой" `u-boot.dtb`, между проходами публичный ключ встраивается в него через `mkimage -K ... -r`, второй проход пересобирает `u-boot.bin` уже с ключом внутри); проверит результат локально (`fdtdump` + `fit_check_sign`, без обращения к железу) и скопирует готовый `u-boot.bin` в `load_chain/`.

⚠️ **DTB прошивки НЕ подменяется — ключ вписывается в него патчем `board_fdt_blob_setup()`.** Первый вариант (полная замена DTB через `--disable CONFIG_OF_BOARD`) на реальном железе трижды ломался (нумерация MMC, режим SD-карты, и в итоге — настоящий сбой DMA EMMC2-контроллера, воспроизводимо: `mmc read` рапортует успех, но физически не пишет в память) — подробности и вся история находок в [ROADMAP.md](ROADMAP.md), Фаза 13. Вместо замены — `board_fdt_blob_setup()` (патч в `tools/boot_fit/rpi_merge_signature.patch`) копирует узел `/signature/<key>` из СВОЕГО (`OF_SEPARATE`) DTB в DTB прошивки, а не отбрасывает прошивочный DTB целиком — аппаратное описание остаётся ровно тем, на котором плата всегда работала.

### Вручную, по шагам (если скрипт не подходит)

```bash
cd ~
git clone https://github.com/u-boot/u-boot.git u-boot && cd u-boot
git apply /path/to/psych-ward-os/tools/boot_fit/rpi_merge_signature.patch
make CROSS_COMPILE=aarch64-linux-gnu- rpi_4_defconfig
./scripts/config --enable FIT --enable FIT_SIGNATURE --enable RSA --enable RSA_VERIFY \
    --disable LEGACY_IMAGE_FORMAT --disable OF_OMIT_DTB \
    --set-str BOOTCOMMAND "setenv autostart yes; fatload mmc 0 0x20000000 boot.itb; bootm 0x20000000"
make CROSS_COMPILE=aarch64-linux-gnu- olddefconfig
make CROSS_COMPILE=aarch64-linux-gnu- -j"$(nproc)"
# результат: u-boot.bin — но ключ в нём ЕЩЁ НЕ встроен, см. следующий раздел
```

`CONFIG_OF_BOARD` НЕ трогаем (остаётся включённым, дефолт) — DTB прошивки используется как обычно. `--disable OF_OMIT_DTB` всё ещё нужен: свой (`OF_SEPARATE`) DTB — это НОСИТЕЛЬ ключа, `board_fdt_blob_setup()` берёт `/signature` из него.

</details>

---

<details>
<summary><b>🔐 Secure boot загрузочного образа (FIT/RSA, Фаза 13)</b></summary>

С Фазы 13 (см. [ROADMAP.md](ROADMAP.md)) отдельный `boot.scr` на карте больше не используется — boot-команда зашита прямо в `u-boot.bin` (`CONFIG_BOOTCOMMAND`), и сам U-Boot проверяет RSA-подпись образа ядра перед загрузкой (`CONFIG_FIT_SIGNATURE`). Это ДРУГОЙ механизм, чем Ed25519 из Фазы 12 — `tools/sign_elf` тут не используется.

**Быстрый способ**: `./setup_uboot_secure_boot.sh` (см. раздел «🔨 Сборка U-Boot» выше) делает всё сразу — генерирует `.fit-signing-key/`, собирает U-Boot, встраивает в него ключ, проверяет и кладёт `u-boot.bin` в `load_chain/`. Дальше — обычный `./build_and_sign.sh`, он подпишет сам образ ядра.

### Вручную, по шагам (если скрипт не подходит)

Ключ (`.fit-signing-key/` — каталог, не файл, `mkimage -k` требует директорию; в `.gitignore`, только на этой машине):

```bash
mkdir -p .fit-signing-key
openssl genpkey -algorithm RSA -out .fit-signing-key/dev.key -pkeyopt rsa_keygen_bits:2048 -pkeyopt rsa_keygen_pubexp:65537
openssl req -batch -new -x509 -key .fit-signing-key/dev.key -out .fit-signing-key/dev.crt -days 36500 -subj /CN=psych-ward-os-boot-signing
```

Раздел «🔨 Сборка U-Boot» выше (ручные шаги) даёт `u-boot.dtb`, который умеет проверять подписи, но ещё БЕЗ самого ключа. Внедрить ключ и подписать тестовый образ одной командой (она же вписывает публичный ключ в `u-boot.dtb`, флаг `-r` делает проверку обязательной, не опциональной; на реальной плате этот ключ заберёт оттуда и впишет в DTB прошивки уже пропатченный `board_fdt_blob_setup()`):

```bash
cd ~/u-boot
tools/mkimage -f /path/to/boot.its -K u-boot.dtb -k ~/psych-ward-os/.fit-signing-key -r /tmp/test.itb
cp u-boot.dtb dts/dt.dtb   # иначе пересборка не подхватит ключ
rm -f u-boot-dtb.bin u-boot.bin
make CROSS_COMPILE=aarch64-linux-gnu- -j"$(nproc)"   # финальный u-boot.bin теперь с ключом внутри
```

`/path/to/boot.its` тут — готовый (не шаблонный) `.its`, например тот, что `build_and_sign.sh` временно генерирует из `tools/boot_fit/boot.its.template` (можно один раз собрать его вручную для этого шага — важен только сам факт подписи+внедрения ключа, не конкретное содержимое тестового образа).

Проверить локально без железа (входит в комплект самой сборки U-Boot):

```bash
tools/fit_check_sign -f /tmp/test.itb -k u-boot.dtb -c conf-1
```

Готовый `u-boot.bin` скопировать в `load_chain/BOOT/u-boot.bin` (как любой другой файл этой папки — прошивает пользователь через `rt/flash.sh`).

### Рутинная пересборка/подпись образа ядра

`./build_and_sign.sh` (см. ниже) делает это сам, шаг `[6/6]` — рендерит `tools/boot_fit/boot.its.template` под сырой образ прямо из `build-rpi4/apps/sel4test-driver/images/` (в `load_chain/` сырой образ больше не копируется — на SD-карту он не попадает, U-Boot с Фазы 13 грузит только `boot.itb`) и подписывает в `load_chain/BOOT/boot.itb`. `u-boot.bin` при этом НЕ пересобирается — этот шаг нужен отдельно, только при смене `.fit-signing-key/` или конфига U-Boot.

**Модель угроз, честно**: защищён образ ядра + boot-команда. `start4.elf`/`fixup4.dat`/`config.txt`/FAT32-копия `bcm2711-rpi-4-b.dtb`/сам `u-boot.bin` до своего запуска — вне схемы, грузятся GPU-прошивкой RPi4 раньше, чем U-Boot вообще существует. Настоящая защита этого требует OTP secure boot самой платы (прожиг физических fuse — необратимо) — сознательно не делается.

</details>

---

<details>
<summary><b>🔨 Сборка основной прошивки (psych-ward-os, Фаза 3)</b></summary>

Собирается **в этом репозитории**, той же связкой `init-build.sh` + `ninja`, что и на ветке `main` под QEMU, но с платформой `rpi4` вместо `qemu-arm-virt`:

```bash
mkdir -p build-rpi4 && cd build-rpi4
../init-build.sh -DPLATFORM=rpi4 -DAARCH64=1 -DRPI4_MEMORY=<реальный RAM платы: 1024|2048|4096|8192>
ninja
# результат: images/sel4test-driver-image-arm-bcm2711 (root task — уже psych-ward-os, не hello-world)
```

После компиляции образа вы можете убрать предупреждения об ошибках в `main`: В папке `psych-ward-os/projects/sel4test/apps/sel4test-driver/src/rt` есть файл `c_cpp_properties.json` который надо переместить в папку `.vscode` - это нужно чтобы указать анализатору `IntelliSense`, что он работает с кодом для `AArch64`.
</details>

---

<details>
<summary><b>🔏 Подпись бинарников (Ed25519, Фаза 12)</b></summary>

С Фазы 12 (см. [ROADMAP.md](ROADMAP.md)) `load_elf_from_disk()` в `main.cpp` отказывается использовать любой файл с диска без действительной Ed25519-подписи — это касается ВСЕХ файлов из `load_chain/RPI/sbin/`, `load_chain/RPI/service/` и `load_chain/RPI/etc/init.conf` (не только `.elf`).

### Быстрый способ (рекомендуется)

```bash
./build_and_sign.sh
```

Один скрипт в корне репозитория: сам соберёт `tools/sign_elf`, если его ещё нет; проверит наличие приватного ключа (`.signing-key`) и, если ключа нет, интерактивно предложит его сгенерировать (после чего попросит вставить напечатанный публичный ключ в `main.cpp` и перезапуститься); прогонит `ninja`; подпишет и разложит по `load_chain/` **всё**, что реально собралось в `build-rpi4/apps/sel4test-driver/` — `/sbin` (любой `sb_*`) и `/service` (любой `svc_*`) находятся автогенерацией списка по факту сборки, не хардкодом, так что новая `/sbin`-команда подхватится сама, без правки скрипта. После него — как обычно, `rt/flash.sh` (`-br`).

**`/etc/init.conf` — особый случай**: это не сборочный артефакт, а руками редактируемый текст, поэтому редактировать нужно `load_chain/etc/init.conf.src` (БЕЗ подписи) — `build_and_sign.sh` каждый раз подписывает его заново в `load_chain/etc/init.conf`. Редактировать `init.conf` напрямую нельзя — при повторном запуске скрипта он подпишет уже подписанный файл и трейлеры начнут копиться.

### Узлы схемы (что там внутри)

- **`tools/monocypher/`** — вендоренные исходники [Monocypher](https://monocypher.org/) (`src/monocypher.c`/`.h` + `src/optional/monocypher-ed25519.c`/`.h`), подключены напрямую в сборку `sel4test-driver` (см. `CMakeLists.txt`) — пересобираются автоматически вместе с ядром через `ninja`, отдельно ничего делать не нужно.
- **`tools/sign_elf/sign_elf.c`** — офлайн-утилита подписи, которую `build_and_sign.sh` вызывает сама. Собирается ОТДЕЛЬНО от основной прошивки, ХОСТОВЫМ `gcc` (не `aarch64-linux-gnu-gcc`) — этот бинарник никогда не попадает на плату; вручную (если нужно):
  ```bash
  cd tools/sign_elf
  gcc -O2 -o sign_elf sign_elf.c \
      ../monocypher/src/monocypher.c \
      ../monocypher/src/optional/monocypher-ed25519.c \
      -I../monocypher/src -I../monocypher/src/optional
  ```
- **Ключи** — генерируются ОДИН РАЗ (уже сделано на этой машине; при клонировании репозитория на новой машине — заново, `build_and_sign.sh` сам предложит):
  ```bash
  ./sign_elf genkey ../../.signing-key
  # печатает публичный ключ C-массивом — вставить в main.cpp как OS_PUBLIC_KEY[32]
  ```
  Приватный ключ (`.signing-key` в корне репозитория) — в `.gitignore`, НЕ в git, НЕ на SD-карте, только на этой сборочной машине. Публичный (`OS_PUBLIC_KEY` в `main.cpp`) — не секрет, часть исходников.
- **Подписывание файла вручную** (когда скрипт не подходит — единичный файл и т.п.), вместо `cp`:
  ```bash
  tools/sign_elf/sign_elf sign .signing-key <вход> <выход_в_load_chain>
  ```
  Файл без подписи (или с неверной) — `load_elf_from_disk()` вернёт ошибку, в логе будет `[SIG] отсутствует подпись: <путь>` либо `[SIG] ПОДПИСЬ НЕВЕРНА: <путь>` — команда/сервис просто не запустится, паники всей ОС нет.
- Образ ядра (`sel4test-driver-image-arm-bcm2711`) и встроенные в CPIO драйверы (`uart_driver`/`timer_driver`/`shell`/`blk_driver`/`net_driver`) подписи Ed25519 не требуют — они не проходят через `load_elf_from_disk()`. Загрузочная FAT32-партиция защищена ОТДЕЛЬНЫМ механизмом — см. Фазу 13 выше (RSA/FIT, проверяется самим U-Boot).

</details>

---

<details>
<summary><b>💾 Подготовка SD-карты (2 партиции: FAT32 + exFAT, Фаза 10)</b></summary>

С Фазы 10 (см. [ROADMAP.md](ROADMAP.md)) карта размечена ДВУМЯ MBR-партициями — прошивка RPi4/U-Boot читают только FAT32, `blk_driver` монтирует только exFAT:

- Партиция 1 (`BOOT`, FAT32) — `start4.elf`, `fixup4.dat`, `bcm2711-rpi-4-b.dtb`, `config.txt`, `u-boot.bin`, `boot.itb` (подписанный образ ядра, Фаза 13 — `boot.scr` больше не используется), `overlays/`.
- Партиция 2 (`RPI`, exFAT) — `bin/`, `sbin/`, `etc/`, `conf/`, `service/`, `root/`.

Обе готовые структуры лежат в `load_chain/` этого репозитория, каждая в своём подкаталоге 1:1 с именем партиции — `load_chain/BOOT/` и `load_chain/RPI/` (сам `load_chain/` в `.gitignore`, не в git, собирается локально — см. «🚀 Пайплайны» в начале файла).

### Разметка (macOS)

```bash
diskutil list                     # найти диск карты (например /dev/disk4) — НЕ системный
sudo diskutil partitionDisk /dev/diskN MBR FAT32 BOOT 2GiB ExFAT RPI R
sudo diskutil unmount /dev/diskNs1
sudo newfs_msdos -F 32 -c 32 -v BOOT /dev/rdiskNs1
sudo diskutil mount /dev/diskNs1
```

Проверить, что получилось: `diskutil info /dev/diskNs1` — строка
`Allocation Block Size` должна показать **16384 Bytes**.

### Разметка (Linux)

```bash
lsblk                             # найти диск карты, НЕ системный
sudo umount /dev/sdX*
sudo parted /dev/sdX --script \
    mklabel msdos \
    mkpart primary fat32 1MiB 2049MiB \
    mkpart primary 2049MiB 100%
sudo mkfs.vfat -F 32 -s 32 -n BOOT /dev/sdX1   # -s 32 = 32 сектора = 16 КиБ кластер, см. врезку выше
sudo mkfs.exfat -n RPI /dev/sdX2   # нужен exfatprogs (apt install exfatprogs)
```

У `mkfs.vfat` размер кластера задаётся флагом `-s` (тоже в секторах), в
отличие от `-c` у `newfs_msdos`.


⚠️ **Размер кластера на BOOT определяет время загрузки — это не мелочь.**
Подтверждено на живом железе 2026-09-11:

| разметка BOOT | кластер | блочных чтений на `boot.itb` | время `fatload` |
|---|---|---|---|
| `128MiB` (было) | 512 Б | 139 | 526 мс (3.8 МБ/с) |
| `2GiB` (сейчас) | 16 КиБ | **2** | **107 мс (18.7 МБ/с)** |

Полсекунды с каждой загрузки. Причина в фрагментации: при кластере в один
сектор образ в 2 МБ раскладывался на 139 кусков, и U-Boot читал его 139
отдельными блочными командами вместо одной. Сам транспорт был ни при чём —
те же 2 МБ сырым `mmc read` читаются за 95 мс и при старой разметке тоже,
так что 107 мс это уже практически пол.

**Почему нельзя было просто задать крупный кластер на 128 МиБ.** FAT32 по
спецификации требует не меньше 65525 кластеров, отсюда жёсткое
соотношение:

```
размер кластера <= размер раздела / 65525
```

На 128 МиБ это даёт потолок около 2 КиБ — крупнее физически нельзя, и
`newfs_msdos` в такой тесноте уходила в минимум. То есть увеличивать нужно
было именно РАЗДЕЛ, а не только флаг.

2 ГиБ при кластере 16 КиБ дают ~131000 кластеров — вдвое больше минимума,
без игры на границе. Кластер 32 КиБ брать не стоит: на 2 ГиБ он даёт ровно
65536 кластеров ДО вычета служебных секторов, после вычета проваливается
под минимум, и `newfs_msdos` либо откажет, либо молча сделает FAT16. Для
32 КиБ понадобился бы раздел около 4 ГиБ, а выигрыша поверх 16 КиБ уже
почти нет.

Тип раздела в MBR остаётся `DOS_FAT_32`, прошивка RPi и U-Boot читают как
обычно. Место не пропадает: `R` в конце команды отдаёт весь остаток
разделу `RPI`, он просто становится 27 ГиБ вместо 29.

Две детали, на которых легко споткнуться: **`-c` считается в секторах**
(`-c 32` = 32 × 512 = 16 КиБ), и работать надо с **`/dev/rdiskNs1`** через
`r` — это сырое устройство, `newfs_msdos` на порядок быстрее с ним.

### Копирование файлов

Вручную (Finder/`cp -R`) — на `BOOT` содержимое первого списка выше, на `RPI` — второго.

Либо скриптом `projects/sel4test/apps/sel4test-driver/src/rt/flash.sh` (rsync с хоста сборки на смонтированные тома, запускается на машине с картой — `-h` за полным списком флагов):

```bash
./flash.sh -b       # только BOOT (обновился образ ядра/загрузочные файлы)
./flash.sh -r       # только RPI (обновились bin/sbin/etc/conf/service/root)
./flash.sh -br      # обе партиции сразу
```

</details>

---

<details>
<summary><b>📦 Что лежит на партициях BOOT и RPI и откуда это брать</b></summary>

Пайплайны кладут в `load_chain/` только то, что сами собирают. Остальное —
статичные файлы прошивки RPi4: их не генерирует ни один скрипт, они
кладутся руками один раз и переживают любые пересборки. Если начинаешь с
чистого `load_chain/`, недостающее надо скачать, иначе плата не стартует
(без `start4.elf` она вообще не подаёт признаков жизни).

**Партиция `BOOT` (FAT32)**

| Файл | Откуда |
|---|---|
| `start4.elf` | офиц. репозиторий [`raspberrypi/firmware`](https://github.com/raspberrypi/firmware), каталог `boot/` — прошивка GPU, запускается раньше всего остального |
| `fixup4.dat` | там же, `boot/` — идёт в паре со `start4.elf`, версии должны совпадать |
| `bcm2711-rpi-4-b.dtb` | там же, `boot/` — дерево устройств; U-Boot дописывает в него наш публичный ключ (см. «Secure boot») |
| `overlays/` | там же, `boot/overlays/` — у нас лежит только `disable-bt.dtbo`, остальные не нужны |
| `config.txt` | наш, лежит в репозитории: `arm_64bit`, `arm_freq`, `kernel=u-boot.bin`, `enable_uart`, `enable_jtag_gpio` |
| `u-boot.bin` | собирает `setup_uboot_secure_boot.sh` (с вшитым публичным ключом) |
| `boot.itb` | собирает и подписывает `build_and_sign.sh`, шаг `[6/6]` — при каждой сборке |

Скачать статичную часть (один раз, ~90 МБ трафика — берётся мелководный клон):

```bash
git clone --depth 1 https://github.com/raspberrypi/firmware.git /tmp/rpi-fw
mkdir -p load_chain/BOOT/overlays
cp /tmp/rpi-fw/boot/start4.elf          load_chain/BOOT/
cp /tmp/rpi-fw/boot/fixup4.dat          load_chain/BOOT/
cp /tmp/rpi-fw/boot/bcm2711-rpi-4-b.dtb load_chain/BOOT/
cp /tmp/rpi-fw/boot/overlays/disable-bt.dtbo load_chain/BOOT/overlays/
```

Версии `start4.elf` и `fixup4.dat` брать строго из одного среза репозитория:
это одна прошивка, разложенная на два файла, и вразнобой они не работают.

**Партиция `RPI` (exFAT)**

Здесь ничего скачивать не нужно — весь состав собирает `build_and_sign.sh`
(шаг `[4/6]` раскладывает, `[5/6]` подписывает каждый `.elf`):

| Каталог | Что внутри |
|---|---|
| `sbin/` | системные утилиты (`ls`, `cat`, `cp`, …) и `sbin/tests/` — тестовые бинарники |
| `bin/` | пользовательские программы |
| `service/` | то, что поднимает `init.conf` при загрузке |
| `etc/` | `init.conf`, `auto_restart.conf` — простой текст, не подписываются |
| `conf/`, `root/`, `mnt/` | конфигурация, домашний каталог, точки монтирования |

Подпись обязательна: с Фазы 12 `load_elf_from_disk()` отказывается
запускать неподписанный `.elf`. Поэтому класть бинарники на `RPI` руками
(`cp`) нельзя — только через `build_and_sign.sh` или `tools/sign_elf/sign_elf sign`.

**Обновление прошивки контроллера USB (VL805) — разовая операция, не часть загрузки**

Зачем: в версии `0x0138C0` производитель починил обработку
split-транзакций — это обмен с Full/Low Speed устройством через TT хаба,
то есть наша USB-клавиатура (весь USB2 на RPi4 идёт через встроенный хаб
VIA, поэтому клавиатура всегда за ним). На более старых прошивках драйвер
включает программный обход, и это видно в логе загрузки строкой
`[USB] VL805: прошивка старше 0x0138C0 ...`.

Где живёт прошивка: у Pi 4B ревизии 1.4 и новее отдельной EEPROM у VL805
нет — образ лежит в загрузочной EEPROM платы и заливается в контроллер при
каждом старте. Ревизию видно в логе U-Boot: `RPI 4 Model B (0xc03114)` —
последняя цифра кода это ревизия (`4` = 1.4). Поэтому обновляется не
«прошивка VL805» отдельно, а загрузочная EEPROM целиком.

Кто её обновляет: загрузочное ПЗУ самой платы, по файлам на разделе
`BOOT`. Ни Raspberry Pi OS, ни наша ОС в этом не участвуют.

**Шаг 1. Подготовить три файла** (готовые уже лежат в `eeprom-update/`
этого репозитория; каталог не входит ни в сборку, ни в `load_chain/`).
Собрать заново:

```bash
mkdir -p eeprom-update && cd eeprom-update
BASE=https://raw.githubusercontent.com/raspberrypi/rpi-eeprom/master/firmware-2711/latest

# актуальное имя образа посмотреть в каталоге latest — это pieeprom-ГГГГ-ММ-ДД.bin
curl -L -o pieeprom.upd "$BASE/pieeprom-2026-08-04.bin"
curl -L -o recovery.bin "$BASE/recovery.bin"

# pieeprom.sig — ровно то, что делает их rpi-eeprom-digest
sha256sum pieeprom.upd | awk '{print $1}' > pieeprom.sig
echo "ts: $(date -u +%s)"  >> pieeprom.sig
echo "target-soc: 2711"    >> pieeprom.sig
```

Имена файлов на карте обязаны быть именно такими: `pieeprom.upd`,
`pieeprom.sig`, `recovery.bin`.

**Шаг 2. Скопировать их на раздел `BOOT`** карты, рядом со `start4.elf`.

⚠️ Копировать **после** `flash.sh`, а не до: у него `CLEAN_BEFORE_COPY=1`,
он чистит партицию перед синхронизацией и эти три файла удалит.

**Шаг 3. Вставить карту и включить плату.** Питание в этот момент не
трогать. Плата выполнит `recovery.bin`, прошьёт EEPROM и перезагрузится
сама; при подключённом HDMI экран на это время зелёный.

**Шаг 4. Проверить результат.** На карте `recovery.bin` должен
превратиться в `recovery.000` — это и есть признак успешной прошивки.
После этого три файла можно удалить. Затем загрузиться в нашу ОС: в логе
должна быть строка `[USB] VL805: версия прошивки = 0x000138c0` **без**
слов «включаю обход» — обход в драйвере завязан на версию и отключается
сам.

Если запись почему-то не прошла, плата не «кирпич»: тот же `recovery.bin`
на карте и есть штатное средство восстановления, попытку можно повторить.

</details>

---

<details>
<summary><b>🔌 Отладочная машина <code>carto</code> (JTAG) — опционально</b></summary>

Нужна только для отладки под JTAG и для заливки образа в ОЗУ мимо SD-карты. Для обычного цикла «собрал → прошил карту» не требуется вообще — этот раздел можно пропустить.

### Разделение ролей (главное, что путают)

| Машина | Что делает | Чего на ней НЕТ |
|---|---|---|
| Сборочный сервер (этот репозиторий) | `build_and_sign.sh`, GDB с символами, скрипты JTAG | физического доступа к плате |
| `carto` (выделенный Linux-хост) | **только** OpenOCD + физически воткнутый FT232H | дерева сборки — и не должно быть |
| Машина с картой (обычно macOS) | `rt/flash.sh` | всего остального |

GDB запускается **здесь**, а не на carto: порты OpenOCD пробрасываются SSH-туннелем, символы берутся из локального `build-rpi4/`. Копировать билды на carto не нужно — туда едут только конфиги OpenOCD и (для заливки в ОЗУ) плоский образ.

### Что должно быть на carto

Проверено 2026-08-23 — всё уже было из коробки, руками ничего не ставилось:

```bash
ssh nikita@carto
lsusb                # 0403:6014 Future Technology Devices ... FT232H
openocd --version    # 0.12.0
which gdb-multiarch  # /usr/bin/gdb-multiarch
ls /usr/share/openocd/scripts/board/rpi4b.cfg   # готовый, свой не писать
```

`sudo` для OpenOCD **не нужен** — udev-правило `/lib/udev/rules.d/60-openocd.rules` даёт доступ группе `plugdev`, пользователь в ней состоит.

### Настройка (один раз)

```bash
uart_wifi_JTAG/load_over_JTAG/file/jtagload.sh --provision
```

Раскладывает `~/jtag/` на carto: `ft232h-jtag.cfg` (отладка) и `ft232h-jtag-load.cfg` (загрузка в ОЗУ). Каноничные копии обоих лежат в этом репозитории и обновляются на carto при **каждом** запуске `jtagload.sh` — править их прямо на carto бессмысленно, затрёт.

Со стороны платы дополнительно ничего не нужно: `enable_jtag_gpio=1` и `gpio=22-27=np` уже стоят в `load_chain/BOOT/config.txt`. Распиновка (6 проводов + GND, GPIO22-27) — в [uart_wifi_JTAG/debug_of_FT232H/FT232H-jtag-guide.md](../uart_wifi_JTAG/debug_of_FT232H/FT232H-jtag-guide.md), §2.

### Два режима работы

**1. Отладка** — VSCode, панель Run and Debug (`Ctrl+Shift+D`) → `JTAG: RPi4 kernel.elf через FT232H/carto (cpu0)` → `F5`. Туннель и OpenOCD на carto поднимутся сами (`preLaunchTask`). Что нажимать дальше — [debug_of_RP2040/JTAG-GDB-cheatsheet.md](../uart_wifi_JTAG/debug_of_RP2040/JTAG-GDB-cheatsheet.md) (памятка общая, от моста не зависит).

**2. Заливка образа в ОЗУ** — вместо перепрошивки карты. Обновляет ядро, rootserver и драйверы `uart/timer/shell/blk/net/usb`; `wifi.elf`, `/sbin`, `/sbin/tests`, `/service`, `/etc` по-прежнему читаются с карты. Требует, чтобы плата стояла в приглашении U-Boot. Полная методичка — [uart_wifi_JTAG/load_over_JTAG/JTAG-load-guide.md](../uart_wifi_JTAG/load_over_JTAG/JTAG-load-guide.md).

```bash
uart_wifi_JTAG/load_over_JTAG/file/jtagload.sh -b
```

### ⚠️ Правило, которое стоит платы

**Всегда `resume` перед тем, как отключаться.** OpenOCD останавливает cpu0 сам, самим фактом старта — ещё до подключения GDB. Убить OpenOCD (Ctrl+C, закрыть панель задач) **не** резюмит цель: остановка защёлкивается в самом ядре и держится, пока кто-то явно не пришлёт `resume`. Симптом — UART и шелл замерли намертво без всякого отладчика.

Спасение без перезагрузки платы:

```bash
uart_wifi_JTAG/load_over_JTAG/file/jtagload.sh --resume
```

(или задача VSCode `JTAG: резюмнуть зависший cpu0 (спасение)`).

### Ещё одно, про UART

FT232H на carto один, и одноканальный: он физически либо в JTAG-режиме, либо в async-UART — одновременно никак. Поэтому serial-консоль платы берётся не с него, а отдельным каналом (второй адаптер либо беспроводной мост [debug_of_esp32c3](../uart_wifi_JTAG/debug_of_esp32c3/Esp32c3_wireless_uart_guide.md)). Побочный эффект: после сессии OpenOCD нода `/dev/ttyUSB0` на carto пропадает и сама не возвращается — `sudo modprobe -r ftdi_sio && sudo modprobe ftdi_sio` или физический реплаг.

</details>
