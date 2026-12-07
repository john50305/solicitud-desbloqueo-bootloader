# solicitud-desbloqueo-bootloader

Script en Python para solicitar el permiso de desbloqueo de bootloader de Xiaomi a las 00:00 de Pekín.
Solo biblioteca estándar (Python 3.8+), sin dependencias.

## Uso
1. Copia `token.txt.example` a `token.txt` y pega tu cookie `new_bbs_serviceToken` (una por línea).
2. Opcional: `timeshift.txt` con el desfase en ms por línea (si no, se calcula solo).
3. Ejecuta:

       python3 SCRIPT_PERMISO_DESBLOQUEO_v4.py --diagnostico   # no envía nada
       python3 SCRIPT_PERMISO_DESBLOQUEO_v4.py --prueba        # simulacro de 20 s
       python3 SCRIPT_PERMISO_DESBLOQUEO_v4.py                 # menú

Nunca subas ni compartas tu `token.txt`: es una credencial de tu cuenta.
Úsalo solo con tus propias cuentas. Sin garantía.
