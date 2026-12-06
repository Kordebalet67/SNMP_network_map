# SNMP_network_map

# Content
- Configuring SNMP on network devices
- Installation and configuring SNMP on user's devices (Windows, Linux)
- Server application

# Установка службы SNMP в Windows Server
В Windows Server 2025/2022/2019/2016 службу SNMP можно установить из графического интерфейса Server Manager. Перейдите в Add roles and features -> Features. Выберите SNMP Service (если нужно, отметьте также SNMP WMI Providers).

<img width="650" height="450" alt="изображение" src="https://github.com/user-attachments/assets/724edfa6-eb6d-40c1-b8ed-a299d55160b8" />

# Установка SNMP агента в Windows Server Core
В Windows Server Core можно установить SNMP агент с помощью веб-интерфейса Windows Admin Center или с помощью PowerShell.
Если вы используете Windows Admin Center, подключитесь к хосту Windows Server Core, выберите Roles and Features -> SNMP Service.

<img width="700" height="162" alt="изображение" src="https://github.com/user-attachments/assets/5e6b6265-614f-49db-9821-1f112a075662" />

Т.к. в Windows Server Core отсутствует графический интерфейс, а для его управления используется командная строка, вы можете установить службу SNMP из командной строки PowerShell с помощью командлета Install-WindowsFeature.
Проверьте, что служба SNMP не установлена:
```bash
Get-WindowsFeature SNMP*
```

<img width="650" height="92" alt="изображение" src="https://github.com/user-attachments/assets/c747add4-ccd9-4269-a9cd-1dd67a3ee5d8" />

Установите роль SNMP и WMI провайдер:
```bash
Install-WindowsFeature SNMP-Service,SNMP-WMI-Provider -IncludeManagementTools
```
Проверьте, что службы SNMP запущены:
```bash
 Get-Service SNMP*
```
В нашем примере SNMP служба запущена, а SNMPTRAP остановлена.

<img width="250" height="79" alt="изображение" src="https://github.com/user-attachments/assets/a5ae4ceb-246c-4911-b685-c25bbdce592f" />

# Установка службы SNMP в Windows 11
Встроенный агент SNMP можно установить не только в серверных редакция Windows Server, но и на рабочих станциях с десктопными редакцими Windows 11 и 10.
В современных версиях Windows 11 служба SNMP, вынесена в отдельный компонент Feature On Demand (как RSAT и OpenSSH). Вы можете установить компонент SNMP через панель Settings. Перейдите в Settings -> Optional Features -> View Optional Features.
В списке доступных компонентов выберите Simple Network Management Protocol (SNMP) и WMI SNMP Provider. Для начала установки нажмите Next (понадобится интернет-подключение к серверам Microsoft).

<img width="600" height="482" alt="изображение" src="https://github.com/user-attachments/assets/6131319c-9365-494f-8888-bae5c785b61c" />

# Server application design render
<img width="1615" height="915" alt="изображение" src="https://github.com/user-attachments/assets/b7ed1c83-0790-4cd9-baa4-974d23b6eece" />

# Device card render
<img width="255" height="698" alt="изображение" src="https://github.com/user-attachments/assets/3850993d-0af2-4d12-a2aa-99e582260fa1" />


