# REANE Android-Doctor `v1.0.1`

[![REANE Trust](https://img.shields.io/badge/REANE_Trust-Authenticode_Verified-10b981?style=for-the-badge)](https://trust.reane.com.ua/releases.html?app=android-doctor)
[![ClamAV](https://img.shields.io/badge/ClamAV_Enterprise-CLEAN-34d399?style=for-the-badge)](https://trust.reane.com.ua/releases.html?app=android-doctor)
[![VirusTotal](https://img.shields.io/badge/VirusTotal-0%2F63-brightgreen?style=for-the-badge)](https://www.virustotal.com/gui/file/873b26de445ed0c7873fa26b85566bf87348eceaa31caf9f0ec755a5df1660e2)
[![License: MIT](https://img.shields.io/badge/License-MIT-38bdf8?style=for-the-badge)](./LICENSE)

REANE Android-Doctor v1.0.1 — открытый инструмент для диагностики мобильной связи, APN IPv4/IPv6, Private DNS (DoT), 5G NR, ОЗУ, батареи и рекламных системных сервисов Android через ADB без root-прав. Перед любыми изменениями автоматически создаёт JSON-бэкап и формирует автономный HTML-отчёт «ДО → ПОСЛЕ» с гарантированным 1-клик откатом.

---

## ⬇️ Скачать готовый комплект (Работает на любом ПК)

| Канал загрузки | Ссылка | Назначение |
|---|---|---|
| **REANE Trust CDN (Основной)** | [⬇️ REANE-Android-Doctor-v1.0.1-Windows.zip](https://trust.reane.com.ua/api/verification/ecosystem/software/download/VRF-SW-AD2026?format=zip) | Официальный портал с живым отчётом подписи и AV |
| **GitHub Releases (Резервное зеркало)** | [🐙 Releases v1.0.1](https://github.com/ReaneZ/reane-android-doctor/releases/tag/v1.0.1) | Резервный канал загрузки подписанного ZIP и `SHA256SUMS.txt` |
| **Страница релиза и аудита** | [🛡️ trust.reane.com.ua/releases.html?app=android-doctor](https://trust.reane.com.ua/releases.html?app=android-doctor) | Полный паспорт, сертификат Authenticode, ClamAV & VirusTotal |

> **Почему комплект `.ZIP` запускается на любом Windows 10/11 без ошибок?**
> Внутри архива лежат подписанные файлы и умный `.cmd`-лаунчер, который автоматически снимает метку интернета Windows (`Unblock-File`) и запускает PowerShell с `-ExecutionPolicy Bypass` — без ручных настроек системы.

---

## ✨ Возможности

- Встроенная проверка цифровой подписи, авто-предложение установки REANE Root CA и блокировка при модификации файла (SHA-256 Anti-Tamper)
- Работает без root и без удаления личных данных (Android 10–15+, HyperOS/MIUI, Samsung OneUI, AOSP/Pixel)
- Умный фикс APN IPv4, Private DNS (1.1.1.1 / dns.google) и диагностика 5G NR с авто-откатом при сбое
- Оптимизация ОЗУ и фонового сканирования Wi-Fi + проверка Xiaomi Greeze freezer и износа батареи
- Обратимое отключение рекламных/телеметрических пакетов с жёстким белым списком защиты системы
- 3 готовых .cmd-лаунчера: Только проверка, Интерактивное меню и Полный откат из JSON-бэкапа

## 🚀 Быстрый запуск

**Системные требования:** Windows 10 / 11, USB-кабель, включённая «Отладка по USB» на Android-смартфоне (ADB загружается автоматически при необходимости).

1. Скачайте REANE-Android-Doctor-v1.0.1-Windows.zip и распакуйте в любую папку.
2. Подключите телефон по USB (включите «Отладка по USB» и подтвердите ключ на экране телефона).
3. Запустите двойным кликом 1-Check-Phone.cmd для безопасной диагностики (Read-Only) или 2-Fix-Phone-Menu.cmd для интерактивной оптимизации.
4. При необходимости отката всех изменений запустите 3-Rollback-Phone.cmd.

### Запуск одной командой
```powershell
powershell -NoProfile -ExecutionPolicy Bypass -Command "irm https://trust.reane.com.ua/api/verification/ecosystem/software/download/VRF-SW-AD2026?format=zip -OutFile Android-Doctor.zip; Expand-Archive Android-Doctor.zip -DestinationPath .\REANE-Android-Doctor -Force; Start-Process .\REANE-Android-Doctor\1-Check-Phone.cmd"
```

---

## 🛡️ Безопасность, подпись и защита от модификации (Anti-Tamper)

- **Обязательная проверка при запуске (`REANE Trust Integrity Guard`):** перед запуском проверяется криптографическая подпись (`Authenticode` / `PKCS#7`), наличие корневого сертификата **REANE Ecosystem Trust Root CA** на ПК (если не установлен — лаунчер предлагает установить его в 1 клик) и точное совпадение `SHA-256` с официальным реестром REANE Trust.
- **Защита от модификации:** если исходный код был изменён пользователем (Open-Source MIT) или повреждён/подменён, хеш и подпись больше не совпадают — лаунчер **блокирует запуск (`Exit 99`)** с понятным предупреждением и ссылкой на официальный оригинал.
- **Цифровая подпись:** `Microsoft Windows Authenticode SIP V1 + RFC 3161 TSA (REANE Code Signing CA)`
- **Издатель:** `REANE Official Release Signer` (Root CA SHA-1: `11E7E4087D771BE3FF4582C8E8045680A966ABDB`)
- **ClamAV Enterprise Daemon (3.6M+ сигнатур):** `CLEAN` (основной файл и ZIP-архив)
- **VirusTotal v3:** [0/63 — открыть живой отчёт ↗](https://www.virustotal.com/gui/file/873b26de445ed0c7873fa26b85566bf87348eceaa31caf9f0ec755a5df1660e2)
- **ZIP SHA-256:** `7e0a3910723f7aa95df11c73b04d4e40c84fda4a42b4c6fe5b5c68937ae8f907`

### Состав комплекта (`REANE-Android-Doctor-v1.0.1-Windows.zip`)

| Файл | Назначение | Размер | Статус | SHA-256 (префикс) |
|---|---|---:|---|---|
| `Android-Doctor.ps1` | Подписанный скрипт Android-Doctor со встроенной самопроверкой подписи и анти-модификацией | `88960` B | `Signed` | `873b26de445ed0c7…` |
| `1-Check-Phone.cmd` | Read-Only диагностика + проверка подписи REANE Trust перед запуском | `6880` B | `Signed` | `684867786e64c8ed…` |
| `2-Fix-Phone-Menu.cmd` | Интерактивное меню оптимизации + проверка подписи REANE Trust | `6871` B | `Signed` | `e252ba5107b22bda…` |
| `3-Rollback-Phone.cmd` | Полный откат из JSON-бэкапа + проверка подписи REANE Trust | `6885` B | `Signed` | `68f7a57d6c46c239…` |
| `REANE-Verify-Integrity.ps1` | Подписанный модуль криптографической проверки подписи, Root CA и защиты от модификации | `21211` B | `Signed` | `2b6c37c758da879b…` |
| `Install-REANE-RootCA.cmd` | Установка корневого сертификата REANE Root CA в 1 клик | `6478` B | `Signed` | `0ba383aade72028c…` |
| `REANE-Root-CA.cer` | Корневой сертификат REANE Ecosystem Trust Root CA | `2021` B | `Verified` | `75ec24fae324f957…` |
| `README.md` | Полное руководство по режимам и модулям Android-Doctor | `3835` B | `Verified` | `3fdeade5c3e567d1…` |
| `LICENSE` | Свободная открытая лицензия MIT | `1099` B | `Verified` | `e8ba080ac2d7da92…` |
| `SHA256SUMS.txt` | Контрольные суммы SHA-256 всех файлов комплекта | `761` B | `Verified` | `bbe97dc23e83a371…` |

---

## 🔒 Приватность и прозрачная телеметрия (Zero-PII)

- Исходный код полностью открыт под лицензией **MIT**.
- Умный лаунчер выполняет один неблокирующий анонимный запрос счётчика запусков (`artifact_id`, `version`, `platform`) на `trust.reane.com.ua` (таймаут 2 сек) для статистики и проверки обновлений — **без имён ПК, логинов, файлов и сырых IP**.
- Чтобы полностью отключить учёт запусков, задайте переменную окружения:
  ```cmd
  set REANE_NO_TELEMETRY=1
  ```

## 📄 Лицензия

Распространяется свободно по лицензии [MIT License](./LICENSE) © 2026 REANE Network.
