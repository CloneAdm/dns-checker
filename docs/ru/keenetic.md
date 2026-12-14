# KeeneticOS / Entware (экспериментально)

Не путайте штатную командную строку KeeneticOS (NDM CLI) с Linux-оболочкой Entware. Проект рассчитан на устройства с установленным Entware и доступной BusyBox/ash. Поддержка OPKG зависит от модели и версии прошивки. См. [OPKG](https://support.keenetic.com/titan/kn-1812/en/18481-opkg.html) и [установка Entware на USB](https://support.keenetic.com/titan/kn-1812/en/20980-installing-the-entware-repository-on-a-usb-drive.html). Используйте инструкцию именно своей модели. Не перепрошивайте роутер ради этого проекта.

1. Подготовьте Entware по инструкции производителя; убедитесь, что SSH открывает оболочку с `/opt/bin`, а не NDM CLI. Порт SSH определяется конфигурацией Entware (нередко 222), не предполагайте его автоматически.
2. Скопируйте `check-dns-keenetic.sh`, `check-dns-openwrt.sh`, `config.json` и необязательный локальный конфиг в `/opt/dns-checker` (или другой доступный каталог) через SCP/SFTP.
3. Запустите проверку. Если отсутствует jq, явно разрешите установку через opkg.

```sh
cd /opt/dns-checker
sh check-dns-keenetic.sh --help
sh check-dns-keenetic.sh --install-deps --group RU --no-save
sh check-dns-keenetic.sh --group RU --type Both --output-dir /opt/dns-checker/reports
```

Загрузчик добавляет /opt/bin и /opt/sbin в PATH только текущего процесса, проверяет доступность команд и при явном флаге устанавливает jq, если не найден jsonfilter/jq. Прошивка, системный DNS и firewall не изменяются. Это совместимость на уровне Entware/Lite, не приложение в веб-интерфейсе KeeneticOS. Физический Keenetic не проверялся. Winetic и другие сторонние прошивки требуют самостоятельной проверки оболочки и пакетов. Если Entware недоступен, запускайте полноценную утилиту на компьютере за роутером.

## Возможности 6.0

[Диагностика сети, история и агенты](monitoring.md). Облегчённый режим сохраняет прежний набор функций; SQLite, Textual, DoH/DoT и полноценный агент требуют отдельного совместимого Python-окружения. Не устанавливайте uv на роутер автоматически.
