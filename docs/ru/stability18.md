# DNS Checker 18.0 — стабилизация доверия и проверок

Релизы 17.1–18.0 накопительные. Используйте итоговый публичный ZIP поверх остановленной программы, предварительно сохранив базу. Новые команды:

```powershell
uv run python check_dns.py tools anchors-review data/root-candidate.zip --root-ca data/iana-ca.pem --root-ca-sha256 $TrustedCAHash
uv run python check_dns.py tools anchors-compare data/root-current.zip data/root-candidate.zip --root-ca data/iana-ca.pem --root-ca-sha256 $TrustedCAHash
uv run --extra dnssec python check_dns.py tools dnssec-chain example.com --root-bundle data/root-candidate.zip --root-ca data/iana-ca.pem --root-ca-sha256 $TrustedCAHash
```

Оба пакета проверяются через CMS и независимо закреплённый CA; принимаются только действующие DS. Активное доверие не изменяется. Сравнение не реализует RFC 5011 и не защищает от повторного предъявления ранее подписанного действующего пакета. Полная рекурсивная классификация DNSSEC insecure/bogus не завершена. Проверка QUIC и внешних сервисов, нативные платформы, физические роутеры и сборки требуют отдельной приёмки. CI проверяет имеющийся uv.lock без обновления; при отсутствии lock создаётся заново, что не обеспечивает воспроизводимость между сборками. См. stability17.md.
