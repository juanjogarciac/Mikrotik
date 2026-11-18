# Plantilla. Copia a ROUTER-SETUP.rsc (ignorado por git), pon tu contraseña y pégalo en el terminal de RouterOS.
# NO subas la versión con la contraseña real al repositorio.
# 'sniff' solo se usa para la captura de paquetes por regla (botón Capturar); quítala si no la quieres.
# IP del servidor donde corre la app:
:local appip "192.168.0.129"

/user group add name=api-manager policy=read,write,api,test,!local,!telnet,!ssh,!ftp,!reboot,!policy,!winbox,!password,!web,!sensitive,sniff,!romon
/user add name=appapi group=api-manager password="CAMBIA-ESTA-CLAVE-LARGA" address=$appip/32

# api-ssl: limitarlo a la IP del servidor y dejar la API sin cifrar desactivada
/ip service set api-ssl address=$appip/32
/ip service set api disabled=yes

# Si api-ssl no tuviera certificado:
# /certificate add name=router-api common-name=192.168.0.1 subject-alt-name=IP:192.168.0.1 key-usage=digital-signature,key-encipherment,tls-server
# /certificate sign router-api
# /ip service set api-ssl certificate=router-api
