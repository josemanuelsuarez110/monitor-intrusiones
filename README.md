# Network Auditor (Scapy + SQLite)

## Requisitos de Instalación
Para que el script de automatización funcione, es necesario instalar la librería `scapy`.
```bash
pip install scapy
```

## Uso del Script Multihilo
El script requiere **privilegios de Administrador** (en Windows) o ser ejecutado con `sudo` (en Linux/macOS) debido a que el sniffing de red trabaja en capa baja (Layer 2).

Para ejecutarlo en tu red por defecto:
```bash
python auditor.py
```

Para especificar una interfaz de red concreta (ej. Wi-Fi conectada):
```bash
python auditor.py -i Wi-Fi
```

## Conexión a Power BI
Los resultados se analizan en tiempo real y se indexan en un archivo local llamado `intrusions.db`.
Usa la consulta SQL incluida en `powerbi_query.sql` usando el **Conector ODBC de SQLite** directo desde Power BI. La consulta agrupa, deduce patrones y normaliza el campo *Timestamp* por hora para un mejor modelado DAX.
