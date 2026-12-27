# BHTTP Ultra — build conservador BHP1

Servidor Go que escucha TCP/80 y reenvía sesiones BHP1 al SSH local TCP/22.

## Importante sobre cifrado

Este build conserva el formato BHP1 recuperado. Su máscara SHA-256 es ofuscación/compatibilidad, **no es cifrado autenticado ni un handshake seguro**. Los datos que llegan al backend SSH quedan protegidos por SSH desde el VPS hacia `127.0.0.1:22`; eso no cifra automáticamente el tramo cliente→VPS.

No se añadió un handshake TLS/Noise inventado porque cualquier cifrado nuevo requiere soporte explícito en el cliente. TLS 1.3/X25519 sería una opción estándar para una siguiente versión, pero el cliente tendría que conectarse con TLS y validar el certificado. No se debe afirmar compatibilidad universal sin probar cada cliente.

## Requisitos

- Linux amd64 (también compila en otras arquitecturas compatibles con Go).
- Go 1.22 o superior para compilar.
- SSH escuchando en `127.0.0.1:22`.
- TCP/80 libre.

## Compilar

```bash
go build -trimpath -ldflags='-s -w' -o bhttp-ultra .
```

## Instalar

Descomprime el paquete y ejecuta como root:

```bash
bash install.sh
```

El instalador **no mata ni deshabilita** servicios que ya estén usando el puerto 80. Si detecta el puerto ocupado, se detiene para evitar interrumpir el VPS.

## Diagnóstico

```bash
systemctl status bhttp-ultra --no-pager -l
journalctl -u bhttp-ultra -f
ss -lntp | grep -E ':80|:22'
```

## Compatibilidad

El formato BHP1 está reconstruido a partir del código fuente disponible, no de una especificación oficial ni de una captura del APK. Probar primero con el cliente real y tráfico de prueba antes de usarlo en producción.
