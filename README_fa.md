# Chimera Client (`clash-rs`)

[中文](README.md) | [English](README_en.md) | [Русский](README_ru.md) | [فارسی](README_fa.md)

> **Chimera Client** هستهٔ کلاینت در اکوسیستم پراکسی Chimera است که با Rust نوشته شده است.

## اکوسیستم Chimera

پیکان‌های برنامه‌ها به `Chimera_Client` نحوهٔ استفادهٔ آن‌ها از هسته را نشان می‌دهند. هستهٔ کلاینت از طریق شبکه با `Chimera_Server` ارتباط برقرار می‌کند. `Proxy_Wiki` فقط برای ارائهٔ مستندات است.

```mermaid
flowchart LR
  subgraph apps["برنامه‌ها و دستگاه‌ها"]
    direction TB
    desktop["Chimera<br/>Tauri + React"]
    android["AChimera<br/>Android + Kotlin"]
    openwrt["OpenChimera<br/>OpenWrt"]
  end

  client["⭐ این پروژه<br/>Chimera_Client<br/>هستهٔ کلاینت به زبان Rust"]
  server["Chimera_Server<br/>هستهٔ سرور به زبان Rust"]
  service["Chimera_Service<br/>سرویس محلی با دسترسی ویژه"]
  wiki["Proxy_Wiki<br/>مستندات"]

  desktop -->|دانلود و مدیریت هستهٔ اختیاری| client
  desktop -->|IPC محلی و مدیریت سرویس سیستم| service
  android -->|clash-lib + UniFFI| client
  openwrt -->|بسته‌بندی و مدیریت| client
  client -->|VLESS / REALITY و سایر پروتکل‌ها| server

  classDef app fill:#eaf2ff,stroke:#5b8def,color:#17365d,stroke-width:1.5px
  classDef core fill:#e9f8ef,stroke:#36a269,color:#17452b,stroke-width:1.5px
  classDef serverNode fill:#fff1e6,stroke:#e58a3a,color:#5c3214,stroke-width:1.5px
  classDef docs fill:#f3eaff,stroke:#9b70d6,color:#38245c,stroke-width:1.5px
  classDef current fill:#dceaff,stroke:#1769ff,color:#082f6b,stroke-width:3px
  class desktop,android,openwrt app
  class client current
  class service core
  class server serverNode
  class wiki docs
```

**سکوهای هدف برای ساخت هسته**

![Windows](https://img.shields.io/badge/Windows-0078D6?logo=windows&logoColor=white) ![macOS](https://img.shields.io/badge/macOS-000000?logo=apple&logoColor=white) ![Linux](https://img.shields.io/badge/Linux-FCC624?logo=linux&logoColor=black)

- [Chimera](https://github.com/MFSGA/Chimera) — برنامهٔ دسکتاپ مدیریت پراکسی که با Tauri، React و Rust ساخته شده است و می‌تواند Chimera Client را دانلود و مدیریت کند.
- [Chimera_Client](https://github.com/MFSGA/Chimera_Client) — هستهٔ کلاینت این مخزن که با Rust و با الهام از معماری `clash-rs` برای استفاده در دسکتاپ، اندروید و OpenWrt توسعه یافته است.
- [Chimera_Server](https://github.com/MFSGA/Chimera_Server) — هستهٔ سرور به زبان Rust با هدف سازگاری جزئی با Xray. تمرکز فعلی توسعه بر پشتیبانی از اتصال‌های ورودی است.
- [Chimera_Service](https://github.com/MFSGA/Chimera_Service) — سرویس محلی با دسترسی ویژه برای انجام عملیات شبکه در سطح سیستم و مدیریت فرایندهای هستهٔ پراکسی.
- [AChimera](https://github.com/MFSGA/AChimera) — کلاینت اندروید به زبان Kotlin که از `clash-lib` این مخزن استفاده می‌کند و توابع Rust را از طریق UniFFI فراخوانی می‌کند.
- [OpenChimera](https://github.com/MFSGA/OpenChimera) — هستهٔ Chimera Client را برای OpenWrt بسته‌بندی می‌کند و امکان پیکربندی با UCI و مدیریت سرویس با procd را فراهم می‌کند.
- [Proxy_Wiki](https://github.com/MFSGA/Proxy_WIKI) — مستندات پروژه‌ها، پروتکل‌ها و راه‌اندازی. [مطالعهٔ آنلاین](https://mfsga.github.io/Proxy_WIKI/)

## معرفی پروژه

Chimera Client یک پروژهٔ کلاینتی بر پایهٔ Rust است که پشتهٔ پراکسی شبکهٔ Clash را بازپیاده‌سازی می‌کند. هدف پروژه این است که تا حد ممکن با سبک پیکربندی و شیوهٔ استفادهٔ Clash / Mihomo سازگار بماند و در عین حال از مزیت‌های Rust مثل ایمنی نوعی بهتر، runtime ناهمگام، مشاهده‌پذیری و نگه‌داری چندسکویی استفاده کند.

کد فعلی عمدتاً بر اساس معماری پروژهٔ بالادستی [`clash-rs`](https://github.com/Watfaq/clash-rs) ساخته شده و سپس برای نیازهای Chimera در حوزهٔ پروتکل‌ها، runtime و رابط‌های کنترلی گسترش یافته است. این پروژه در حال حاضر ماژول‌های اصلی مانند CLI، تجزیهٔ پیکربندی، مونتاژ runtime، DNS، مسیریابی، مدیریت inbound و outbound، پروتکل‌های پراکسی، TUN، REST API و بازبارگذاری داغ پیکربندی را شامل می‌شود.

## اهداف پروژه

- **تجربهٔ پیکربندی سازگار با Clash**: حفظ تجربهٔ آشنای YAML و توسعهٔ تدریجی پشتیبانی از پراکسی‌ها، گروه‌های پراکسی، قوانین، DNS، TUN، پروفایل‌ها و API کنترل خارجی.
- **runtime بومی Rust**: استفاده از `tokio`، نوع‌دهی قوی، خطاهای ساخت‌یافته و `tracing` برای افزایش پایداری و نگه‌داری بهتر.
- **هستهٔ ماژولار پراکسی**: جدا نگه داشتن مسئولیت‌های DNS، router، dispatcher، inbound، outbound، profile و API تا بتوان آن‌ها را مرحله‌به‌مرحله توسعه و آزمایش کرد.
- **چندسکویی و قابل‌تعبیه**: `clash-netstack` یک پشتهٔ شبکه مبتنی بر smoltcp فراهم می‌کند، اما README آن را برای استفادهٔ تولیدی مناسب نمی‌داند. `clash-ffi` هنوز فقط اسکلت اولیه است و FFI قابل‌استفاده‌ای ارائه نمی‌دهد. پروژهٔ AChimera رابط UniFFI خود را برای `clash-lib` توسعه می‌دهد. وضعیت بلوغ و مرز پشتیبانی بسته‌های workspace در [جدول بلوغ بسته‌ها](docs/workspace-package-maturity.md) آمده است.

## قابلیت‌های فعلی و در حال تکمیل

- XHTTP
- VLESS + Reality + TCP
- Trojan + TLS + WebSocket
- Hysteria2
- **[Tsubasa Streams](docs/tsubasa.md)** · قابلیت `tsubasa` برای TCP و UDP در ساخت پیش‌فرض فعال است. کتابخانهٔ انتقال مجوز غیرتجاری دارد.
- SOCKS5 inbound / outbound
- HTTP / Mixed listening ports
- حالت TUN
- DNS resolver، DNS listener، Fake IP و DNS filtering
- گروه‌های پراکسی شامل Selector، URLTest و Fallback
- REST API controller
- بازبارگذاری داغ فایل پیکربندی
- دانلود و جست‌وجوی MMDB، ASN MMDB و Geosite
- انتخاب TLS crypto provider از طریق `aws-lc-rs` یا `ring`

بخش‌هایی از پروژه هنوز در حال تکمیل هستند. سازگاری پروتکل‌ها، رفتار چندسکویی و پوشش تست با ادامهٔ توسعه بهتر خواهد شد.

## روند اجرا

برای اجرای کلاینت:

```bash
cargo run -p clash-rs -- -c config.yaml
```

نمای کلی فرایند راه‌اندازی:

1. `clash-bin` آرگومان‌های خط فرمان را با `clap` تجزیه می‌کند.
2. اگر فایل پیکربندی وجود نداشته باشد، CLI به‌صورت خودکار یک فایل حداقلی با محتوای `port: 7890` می‌سازد.
3. اگر `-t` یا `--test-config` داده شود، برنامه فقط پیکربندی را parse می‌کند و نتیجهٔ اعتبارسنجی را برمی‌گرداند.
4. در اجرای عادی، `clash-bin` تابع `clash-lib::start_scaffold` را صدا می‌زند.
5. `clash-lib` یک Tokio runtime می‌سازد، YAML را parse می‌کند و آن را به ساختار داخلی runtime تبدیل می‌کند.
6. هسته، لاگ، کش، DNS resolver، outbound manager، router، dispatcher، authenticator، inbound manager، DNS listener، TUN runner و REST API runner را مقداردهی می‌کند.
7. runtime به Ctrl+C یا shutdown token داخلی گوش می‌دهد و از طریق API از hot reload پیکربندی پشتیبانی می‌کند.

دستورهای رایج:

```bash
cargo run -p clash-rs -- -c config.yaml
cargo run -p clash-rs -- --config config.yaml --directory .
cargo run -p clash-rs -- -t -c config.yaml
cargo run -p clash-rs -- --version
```

## طراحی feature ها

پروژه از Cargo features برای کنترل قابلیت‌های اختیاری استفاده می‌کند. feature های رایج:

- `tls`: فعال‌سازی TLS مبتنی بر Rustls / Tokio Rustls
- `ws`: فعال‌سازی انتقال WebSocket
- `trojan`: فعال‌سازی پروتکل Trojan
- `hysteria`: فعال‌سازی قابلیت‌های QUIC / H3 برای Hysteria / Hysteria2
- `reality`: فعال‌سازی انتقال Reality
- `tun`: فعال‌سازی TUN، netstack و مسیریابی سیستمی
- `port`، `http_port`، `mixed_port`: فعال‌سازی HTTP / Mixed listening ports
- `aws-lc-rs`، `ring`: انتخاب crypto provider
- `tproxy`، `redir`: قابلیت‌های مرتبط با پراکسی شفاف

به‌صورت پیش‌فرض `clash-bin` ویژگی‌های `standard`، `aws-lc-rs`، `tsubasa`، `dashboard` و `mcp` را فعال می‌کند. سرویس محلی MCP به‌طور پیش‌فرض خاموش است. `standard` نیز `trojan`، `ws`، `tls`، `hysteria`، `reality`، `port`، `tun` و دیگر قابلیت‌های اصلی را فعال می‌کند.

## دستورات توسعه

```bash
cargo check --all
cargo build
cargo run -p clash-rs -- -c config.yaml
cargo fmt
cargo clippy --all-targets --all-features
cargo test --all
```

اجرای یک crate خاص یا یک تست مشخص:

```bash
cargo test -p clash-lib
cargo test -p clash-lib put_configs_reloads_runtime_from_file
```

اجرای شبیه به CI:

```bash
CLASH_RS_CI=true cargo test --all --all-features
```

## نکات فعلی

- پروژه هنوز با سرعت در حال تغییر است و برخی رفتارهای پروتکل، پلتفرم و API هنوز نیاز به تکمیل دارند.
- نسخهٔ Rust edition برابر `2024` است.
- در توسعه بهتر است ابتدا `cargo check --all` اجرا شود و سپس بسته به دامنهٔ تغییر، `cargo fmt`، `cargo clippy --all-targets --all-features` و `cargo test --all` اجرا شوند.
- هنگام تغییر کدهای مربوط به config، DNS، routing، رفتار پراکسی یا چرخهٔ عمر runtime، بهتر است تست‌های متمرکز اضافه شوند تا hot reload و controller API آسیب نبینند.
- قابلیت‌هایی مثل TUN، Reality، Hysteria2، WebSocket و TLS به feature ها و شرایط محیطی سیستم وابسته هستند. برای عیب‌یابی این بخش‌ها معمولاً باید هم‌زمان build feature ها، مجوزهای سیستم و شرایط شبکه بررسی شوند.

## مسیرهای بعدی

1. سامان‌دهی wiki پروژه
2. ادامهٔ تکمیل سازگاری با پیکربندی‌های Clash / Mihomo تا پیکربندی‌های رایج به‌طور پایدار parse و convert شوند
3. تقویت پیاده‌سازی پروتکل‌ها، به‌ویژه VLESS Reality، Trojan، Hysteria2، WebSocket، TLS و رفتار UDP
4. بهبود مدیریت تفاوت‌های TUN، DNS hijack، Fake IP و system route در Windows، Linux و macOS
5. افزایش سازگاری REST API با controller های Clash / Mihomo
6. گسترش تست‌های یکپارچه برای بارگذاری پیکربندی، hot reload، تطبیق rule، DNS، inbound listener و زنجیرهٔ outbound dialing

## مشارکت

#### اگر در استفاده یا در پیاده‌سازی کد مشکلی دارید، issue و PR خوش‌آمد است.
#### حتی اگر کاملاً تازه‌کار هستید، ابتدا [wiki](https://mfsga.github.io/Proxy_WIKI/) را بخوانید و بعد سؤال‌های دقیق‌تری بپرسید. من تا جایی که بتوانم پاسخ می‌دهم.
#### یکی از هدف‌های مهم این پروژه نیز جذب توسعه‌دهندگان بیشتر برای مشارکت است.

## اگر پروژه برای شما مفید بود، خوشحال می‌شوم ستاره بدهید 🧡
