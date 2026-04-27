# Ransomware Detector

Monitor comportamental Python em tempo real que detecta indicadores de atividade de ransomware no sistema de arquivos Windows. Usa `watchdog` para monitorar eventos de arquivo, detecta altas taxas de modificação/renomeação, extensões conhecidas de ransomware, ransom notes e tentativas de deletar shadow copies. Gera alertas no console e relatórios HTML/JSON ao encerrar.

---

## Funcionalidades

| Detector | Indicador Monitorado | Threshold / Lógica |
|---|---|---|
| **File Rate Monitor** | Taxa de modificacao/criacao de arquivos | >50 eventos/min na janela de 60s |
| **Ransomware Extension** | Criacao de arquivo com extensao conhecida | Lista de 35+ extensoes (.locked, .WNCRY, .ryuk, .conti, .lockbit, etc.) |
| **File Rename Detection** | Renomeacao para extensao de ransomware | Deteccao imediata em `on_moved` |
| **Mass Rename Alert** | Volume alto de renomeacoes em um diretorio | >30 renames/60s no mesmo diretorio |
| **Ransom Note Detection** | Nomes de arquivo com padrao de ransom note | 20+ padroes: `!readme!`, `how_to_decrypt`, `decrypt_instruction`, etc. |
| **Shadow Copy Monitor** | Processos executando `vssadmin delete shadows` | Polling a cada 15s via `Get-Process` |
| **VSS Event Log** | Erros VSS (Event IDs 8193, 8194, 513) | Consulta ao Application Event Log |
| **Alert Cooldown** | Evita flood de alertas repetidos | 30s cooldown por tipo+detalhe |

---

## Requisitos

```bash
pip install watchdog
```

- Python 3.10+
- Windows 10/Server 2016+
- PowerShell disponivel para monitoramento de shadow copies
- Recomendado executar como Administrador

---

## Uso

```bash
# Iniciar monitoramento (Ctrl+C para parar e gerar relatório)
python ransomware_detector.py

# Executar em background (como serviço via NSSM)
nssm install RansomwareDetector "python" "C:\tools\ransomware_detector.py"
nssm start RansomwareDetector
```

---

## Paths Monitorados por Padrao

```python
MONITOR_PATHS = [
    "~\Documents",
    "~\Desktop",
    "~\Downloads",
    "C:\Users\Public\Documents",
]
```

> Para adicionar mais paths, edite `MONITOR_PATHS` no topo do script. Evite monitorar `C:\Windows\System32` (muita atividade legitima).

---

## Saida Esperada

```
============================================================
  RANSOMWARE BEHAVIORAL DETECTOR v1.0 — TrustIT
  Host: WORKSTATION-01
  Monitoring 4 path(s)
  Press Ctrl+C to stop and generate report
============================================================
2026-04-24 10:30:01 [INFO] [*] Monitoring: C:\Users\lucas\Documents
2026-04-24 10:30:01 [INFO] [*] Monitoring: C:\Users\lucas\Desktop
2026-04-24 10:30:01 [INFO] [+] Monitoring active. Thresholds: 50 files/min | Extensions: 35 tracked

# Ao detectar atividade suspeita:
2026-04-24 10:31:44 [WARNING] [Critical] Ransomware Extension Detected: File created with ransomware extension '.locked': C:\Users\lucas\Documents\relatorio.pdf.locked (3 similar in window)
2026-04-24 10:31:44 [WARNING] [Critical] High File Modification Rate: File modification rate 73/min exceeds threshold (50/min). Possible mass encryption.
2026-04-24 10:31:45 [WARNING] [Critical] Shadow Copy Deletion Attempt: Shadow copy deletion detected! Process 'cmd.exe' (PID 5872): vssadmin delete shadows /all /quiet
```

---

## Extensoes de Ransomware Monitoradas (amostra)

```
.locked .encrypted .crypt .enc .vault .WNCRY .wncryt .wcry
.petya .ryuk .conti .hive .lockbit .sodinokibi .revil .maze
.netwalker .babuk .blackmatter .avaddon .darkside
+ 15 outras variacoes
```

---

## Estrutura do Alerta

```json
{
  "timestamp": "2026-04-24T10:31:44.123456",
  "type": "Ransomware Extension Detected",
  "severity": "Critical",
  "detail": "File created with ransomware extension '.locked': C:\\Users\\lucas\\Documents\\relatorio.pdf.locked (3 similar in window)",
  "file": "C:\\Users\\lucas\\Documents\\relatorio.pdf.locked",
  "extension": ".locked",
  "count_in_window": 3
}
```

---

## Resposta a Incidente

Se o detector disparar alertas Critical de mass encryption:

1. Isole o host da rede imediatamente
2. NAO desligue — preserve evidencias volateis (memoria RAM)
3. Execute `vssadmin list shadows` para verificar backups
4. Consulte o JSON gerado para timeline de arquivos afetados
5. Identifique o processo responsavel pelo PID nos alertas

---

*TrustIT — Lucas Santos | Analista TI N3 | Cibersegurança Windows/AD*
