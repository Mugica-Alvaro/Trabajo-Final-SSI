# Trabajo Final SSI — Memoria técnica

**Grupo 13 — Álvaro Múgica García**

## 1. Introducción y objetivos

El trabajo consiste en analizar y explotar tres binarios vulnerables de
complejidad creciente y, finalmente, encapsular la explotación remota en una
herramienta reutilizable:

- **Parte 1 (`biblioteca`, 32 bits):** desbordamiento de pila local con retorno
  a una función interna (`ret2win`).
- **Parte 2 (`smtp2.64.bin`, 64 bits):** desbordamiento remoto en un servidor
  SMTP con retorno a una función que lanza una shell (`ret2func`).
- **Parte 3:** módulo de explotación para Metasploit que automatiza la Parte 2
  y permite entregar cualquier payload soportado, en particular Meterpreter.

Un hilo conductor recorre las tres fases: los tres binarios tienen **NX
activado** (pila no ejecutable), por lo que en ningún caso es viable inyectar
*shellcode* en la pila y saltar a él. La estrategia obligada es **reutilizar
código ya presente en el binario** redirigiendo la dirección de retorno.

## 2. Entorno y herramientas

El análisis se realizó con herramientas estándar, sin extensiones de depuración
de terceros:

- `file` y `readelf`: tipo de binario, arquitectura y cabeceras.
- `checksec`: comprobación de protecciones (NX, canario, PIE, RELRO).
- `objdump -d` (desensamblado) y `objdump -s` (contenido de secciones, p. ej.
  `.rodata` para localizar cadenas).
- `nm`: resolución de símbolos (direcciones de funciones).
- `gdb` (sin `pwndbg` ni `gef`): confirmación de *offsets*, estado de registros
  y diagnóstico de fallos.
- `socat`: emulación local del servicio TCP (`socat TCP-LISTEN:PUERTO,reuseaddr,fork EXEC:./binario`).
- `python3`: desarrollo de los exploits de las Partes 1 y 2.
- `msfconsole`: validación del módulo de la Parte 3.

## 3. Parte 1 — `biblioteca` (ret2win)

**Análisis.** `file` y `checksec` identifican un ELF de 32 bits (i386), con
**NX activado, sin canario y sin PIE**. La ausencia de PIE es decisiva: las
direcciones son fijas y conocidas, lo que permite saltar a una dirección
absoluta sin fugas de memoria. Se dispuso además del código fuente
(`biblioteca.c`), que se contrastó con el desensamblado.

**Localización de la vulnerabilidad.** El programa es un gestor de biblioteca
con menús. En la opción *Buscar libro*, el campo "Texto a buscar" se lee con
`fgets` sobre un buffer en `-0x58(%ebp)`. El tamaño reservado (88 bytes hasta
`EBP`, más 4 hasta la dirección de retorno guardada) no se corresponde con el
tamaño leído, lo que permite sobrescribir `EIP`. El binario contiene además una
función `win()` (en `0x0804994b`) que vuelca el contenido de `flag.txt`: es el
patrón clásico de *ret2win*.

**Explotación.** El *offset* hasta la dirección de retorno es
**88 + 4 = 92 bytes**. El payload es simplemente `"A" * 92 + p32(0x0804994b)`.
Antes de alcanzar el campo vulnerable hay que navegar por los menús: pantalla de
bienvenida, inicio de sesión (`ssi`/`ssi`), *Gestión de libros* → *Buscar libro*
→ *Título*, y un `ENTER` final sobre la pausa posterior, momento en el que la
función retorna a `win()` y se obtiene la *flag*.

**Justificación de decisiones.** Se descartó inyectar *shellcode* por el NX;
`ret2win` es la técnica natural al existir ya una función que da la *flag*. En
32 bits no existe el requisito de alineación de pila a 16 bytes de SysV AMD64,
por lo que **no fue necesario ningún gadget de alineación**: basta con la
dirección de `win()`. Esta diferencia se vuelve relevante en la Parte 2.

## 4. Parte 2 — `smtp2.64.bin` (ret2func → `/bin/sh`)

**Análisis.** Se trata de un ELF de 64 bits, **enlazado estáticamente**, con
**NX activado**. `checksec` informa de "canary found", pero el análisis del
desensamblado reveló que la función vulnerable **no comprueba canario**: el
servidor es un SMTP mínimo cuya lógica reside en `start_smtp`, que invoca a
`read_data` tras la secuencia `DATA`.

**Localización de la vulnerabilidad.** En `read_data` el prólogo reserva
`sub $0x180,%rsp` (un buffer de **384 bytes** en `rbp-0x180`) y a continuación se
ejecuta un **`scanf("%s", buf)` sin límite de longitud**, que permite desbordar
el buffer. La función termina con `leave; ret` sin ninguna verificación de
canario, de modo que el desbordamiento alcanza directamente la dirección de
retorno.

**Cálculo del *offset*.** Se obtuvo **leyendo el desensamblado**, no con patrón
cíclico: 384 bytes del buffer (`sub $0x180,%rsp`) más 8 bytes del `rbp` guardado
(`push %rbp`) suman **392 bytes** hasta la dirección de retorno. La confirmación
se hizo en `gdb` enviando `"." + \0`, 390 bytes `A` y 8 bytes `B`, y comprobando
que `rsp` apuntaba exactamente a `0x4242424242424242` en la posición del retorno.

**Reutilización de código.** El binario contiene la función `execute_cmd`
(`0x401b86`), que no hace otra cosa que `system("/bin/sh")` (la cadena
`"/bin/sh"` se localizó en `.rodata` con `objdump -s`). Como el binario se sirve
con `socat ... EXEC:./smtp2.64.bin`, la `/bin/sh` hereda el socket como
entrada/salida estándar, de modo que retornar a `execute_cmd` otorga una **shell
remota sobre la propia conexión TCP**.

**Explotación.** El payload enviado al `scanf` es:

```
"." + "\x00" + "A"*390 + p64(0x401016) + p64(0x401b86)
```

Dos decisiones técnicas lo sostienen:

- **Prefijo `"." + "\x00"`.** El bucle de `read_data` termina cuando
  `strcmp(buf, ".") == 0`. Como `strcmp` se detiene en el primer byte nulo, al
  empezar el token con `"."` seguido de `\0` la comparación da igual **aunque
  después venga todo el relleno del desbordamiento**; así la función sale del
  bucle y ejecuta el `leave; ret` ya con la dirección de retorno sobrescrita.
  Esto se dedujo leyendo el desensamblado del bucle, no por prueba y error.
- **Gadget de alineación `0x401016`.** La primera versión, que saltaba directa a
  `execute_cmd`, provocaba un `SIGSEGV`. En `gdb` se observó que el fallo ocurría
  dentro de `do_system`, en una instrucción `movaps`, con `rsp` no alineado a 16
  (`rsp % 16 == 8`). SysV AMD64 exige alineación de pila a 16 bytes en las
  llamadas; la solución fue intercalar un gadget `ret` (de `_init`, en
  `0x401016`) que consume 8 bytes de la pila y corrige la alineación antes de
  `execute_cmd`. Conviene señalar que inicialmente se consideró que el gadget
  "probablemente no hacía falta", y fue la prueba en `gdb` la que demostró lo
  contrario.

**Diálogo SMTP.** Para alcanzar el `scanf` hay que recorrer el protocolo:
`EHLO` (sin argumentos), `MAIL FROM: <...>` y `RCPT TO: <...>` (ambos requieren
el espacio tras los dos puntos; en caso contrario el servidor responde `502`) y
`DATA`. Tras `DATA` hay una primera línea que consume un `fgets` previo, por lo
que se envía una línea cualquiera (`x`) antes del payload que llega al `scanf`.

**Problemas encontrados.** Esta fue la fase con más incidencias reales:

- *Pérdida del comando tras el payload.* Las primeras pruebas obtenían shell pero
  moría enseguida. En `gdb` se vio que `system()` sí se ejecutaba (aparecía
  `vfork`), pero la shell se quedaba sin entrada: al enviar el comando junto al
  payload, el `scanf` lo consumía en su buffer de *stdio*. Se resolvió
  introduciendo una **pausa (`sleep`)** entre el envío del payload y el del
  comando.
- *Direcciones no canónicas.* Al confirmar el *offset* con `0x42...`, el fallo no
  ocurría en `0x4242424242424242` sino en el propio `ret`: en x86-64 una
  dirección es canónica solo si sus bits altos son todos 0 o todos 1. Con un
  valor canónico (`0x424242424242`) `rip` sí tomaba ese valor. `execute_cmd`
  (`0x401b86`) es canónica, así que en el exploit final no se dio el problema.
- *Lecturas bloqueadas.* Un `recv` sin *timeout* se quedaba colgado, porque tras
  la línea `x` el servidor no responde y la shell mantiene el socket abierto. Se
  solucionó leyendo **con *timeout***.
- *Ruta de la *flag*.* En local se usó `/flag/flag.txt`, pero en el servidor del
  profesor ese directorio no existía; un `ls` reveló `ssi13_flag.txt` en el
  directorio de trabajo del binario, y se ajustó la ruta del `cat`.
- *Acceso a la red.* La dirección `10.6.31.40` es privada y no es accesible desde
  el exterior; la explotación se lanzó desde la máquina *dummy* por SSH, situada
  en la misma red del laboratorio.

## 5. Parte 3 — Módulo de explotación para Metasploit

**Objetivo y enfoque.** El enunciado pide un módulo que explote remotamente la
vulnerabilidad de la Parte 2 y que sea **compatible con cualquier payload**
soportado por el sistema, validándolo con Meterpreter, en una instalación
estándar y limpia. La clave del diseño es la separación que impone Metasploit
entre el **exploit** (cómo se entra) y el **payload** (qué se ejecuta): el
exploit se escribe una vez y el payload se elige con `set PAYLOAD`.

**Naturaleza de la primitiva.** La vulnerabilidad no proporciona ejecución de
*shellcode* (lo impide el NX), sino **ejecución de comandos**: una `/bin/sh`
conectada al socket. Esto determina la familia de payloads directamente
utilizable (comandos) y obliga a un mecanismo puente para los payloads nativos.

**CmdStager.** Para soportar payloads nativos de Linux x64 —y en particular
Meterpreter, que se entrega como un ELF— el módulo incluye
`Msf::Exploit::CmdStager`. Este mecanismo trocea el ELF del payload en una
secuencia de comandos de shell que lo **reconstruyen en disco, le dan permisos
de ejecución y lo lanzan**. Se eligió el *flavor* **`printf`** porque escribe el
binario con medios locales, **sin depender de `wget`/`curl` ni de conectividad
saliente adicional**, lo que satisface el requisito de funcionar en un entorno
limpio y sin configuraciones particulares.

**Estructura del módulo.** El módulo (`smtp2_64_bof.rb`) hereda de
`Msf::Exploit::Remote`, incluye los *mixins* `Tcp` y `CmdStager`, declara
`Platform => linux` y `Arch => ARCH_X64` (que fijan los payloads compatibles) y
define un *target* con el *offset* (392) y las direcciones del gadget `ret`
(`0x401016`) y de `execute_cmd` (`0x401b86`). El método `exploit` abre la
conexión, reproduce el diálogo SMTP, envía el mismo desbordamiento de la Parte 2
y, con la shell ya activa, invoca `execute_cmdstager`. El método
`execute_command`, al que el *stager* llama con cada fragmento, se limita a
reenviarlo por el socket (`sock.put(comando + "\n")`).

**Justificación de decisiones.** Se mantuvo una **única conexión persistente**:
la misma `/bin/sh` que abre el desbordamiento recibe todos los comandos del
*stager*, lo que simplifica el módulo y evita rehacer el diálogo SMTP por cada
fragmento. Se reutilizó la **pausa (`sleep`)** aprendida en la Parte 2 para dar
tiempo a que la shell esté lista antes de inyectar comandos.

**Problema específico de la Parte 3.** Al trasladar el diálogo SMTP a Ruby se
detectó que el binario compara las órdenes con `strcmp` contra cadenas terminadas
exactamente en `"\n"` (p. ej. `"DATA\n"`). Terminar las líneas en `"\r\n"`
rompía la comparación (un `\r` sobrante), por lo que el módulo usa
exclusivamente `"\n"`, igual que el exploit de la Parte 2.

**Validación.** La primitiva de ejecución de comandos (diálogo SMTP +
desbordamiento + shell sobre el socket) se validó en local sirviendo el binario
con `socat` y comprobando la ejecución de comandos (`id`, `uname -a`). El módulo
se valida en una `msfconsole` estándar copiándolo a
`~/.msf4/modules/exploits/linux/smtp/`, seleccionando
`PAYLOAD linux/x64/meterpreter/reverse_tcp`, fijando `RHOSTS 10.6.31.40`,
`RPORT 4213` (puerto `42XX` con `XX` = nº de grupo) y `LHOST` a la IP de la
máquina atacante en la red del laboratorio, y ejecutando `run` hasta obtener la
sesión Meterpreter. Al ser el objetivo Linux x64, el módulo es compatible con el
resto de payloads de esa plataforma (`linux/x64/shell/reverse_tcp`,
`linux/x64/meterpreter/bind_tcp`, etc.).

<!-- [RELLENAR tras la ejecución en el laboratorio: salida de `getuid` y `sysinfo`
de la sesión Meterpreter obtenida contra 10.6.31.40:4213] -->

## 6. Conclusiones

Las tres fases comparten una misma idea, forzada por el NX: **no inyectar
código, sino redirigir el flujo hacia código existente**. La progresión va de un
`ret2win` local y directo (Parte 1), a un `ret2func` remoto que exige entender
el protocolo de aplicación, la alineación de pila de AMD64 y el comportamiento de
`scanf`/`strcmp` (Parte 2), y culmina en la industrialización de ese exploit como
un módulo de Metasploit que, apoyándose en un *command stager*, convierte una
primitiva de ejecución de comandos en la capacidad de desplegar cualquier payload
nativo, incluido Meterpreter (Parte 3). Los problemas más instructivos —la
alineación de pila diagnosticada en `gdb`, las direcciones no canónicas, el
consumo del comando por el buffer de `scanf` y el formato exacto del diálogo
SMTP— reflejan que la mayor dificultad no estuvo en la idea de la explotación,
sino en los detalles de bajo nivel del entorno de ejecución.
