# 🚨 Reporte Pericial Automatizado de Incidentes & Cadena de Custodia DFIR

> **Generado por FinSecOps-EC SOAR Engine v1.1.0**  
> *Sistema de Auditoría Técnica para Instituciones Financieras (Ecuador)*

---

### 🔐 Certificado Criptográfico de Integridad (ISO/IEC 27001:2022 A.5.28)
- **Fecha UTC de Ejecución:** `2026-12-08T15:57:57.307131+00:00`
- **Archivo de Evidencia Primaria:** `mock_financial_logs.json`
- **Hash SHA-256 del Archivo:** `6f6c5cca455c777abb7a10d4427f5810760f582ae0f7edeb66fa9b886f229299`
- **Merkle Tree Root Hash:** `0866f5b6306b4da96aa98653bceb6a1012ca57c1e04cbb139e2f48177b9d60e2`
- **Estado de Custodia:** `INALTERABLE / WORM VERIFIED`

---

### 🛡️ Incidentes Contenidos Automáticamente

#### [HIGH] KQL-01: Fraude Transaccional + Replay de Token de Sesión (AiTM) (`INC-20261208-002`)
- **Entidad Comprometida:** `socio_azuay_8841`
- **Vector de Origen:** `198.51.100.45 (RU)`
- **Evidencia Forense:** Transferencia de $9500.0 USD sin firma criptográfica DPoP válida.
- **Técnica MITRE ATT&CK:** `T1550.004 (Web Session Cookie Replay)`
- **Acción de Respuesta SOAR:** Bloqueo dinámico de IP en WAF ModSecurity + Retención de fondos en cámara SPI
- **Impacto Legal / GRC:** Normativa de Canales Electrónicos SEPS / ISO 27001 A.8.20

#### [CRITICAL] KQL-02: Exfiltración Masiva de Registros de Socios en Core DB (`INC-20261208-003`)
- **Entidad Comprometida:** `dba_temp_support`
- **Vector de Origen:** `192.168.50.88`
- **Evidencia Forense:** Extracción no autorizada de 4850 registros en tabla Socios_Clientes.
- **Técnica MITRE ATT&CK:** `T1530 (Data from Cloud / Database)`
- **Acción de Respuesta SOAR:** Sesión SQL terminada (KILL SPID) + Cuenta AD inhabilitada + Notificación CISO
- **Impacto Legal / GRC:** Art. 40 y 43 LOPDP Ecuador / Control ISO/IEC 27001:2022 A.8.12

#### [CRITICAL] KQL-03: Asignación No Autorizada a Grupo de Máximo Privilegio (`INC-20261208-004`)
- **Entidad Comprometida:** `compromised_admin_svc`
- **Vector de Origen:** `10.100.4.12`
- **Evidencia Forense:** Cuenta 'shadow_admin_backdoor' elevada a administradores de dominio.
- **Técnica MITRE ATT&CK:** `T1098 (Account Manipulation)`
- **Acción de Respuesta SOAR:** Revocación inmediata del token Kerberos + Remoción de grupo + Bloqueo de cuenta
- **Impacto Legal / GRC:** ISO/IEC 27001:2022 A.5.15 & A.8.2 / Norma de Auditoría SEPS

