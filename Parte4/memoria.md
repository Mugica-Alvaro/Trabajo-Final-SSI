# Trabajo Final SSI

**Álvaro Múgica García y Javier Ignacio Erdozain — Grupo 13**


## Parte 1 — Un gestor de biblioteca con buffer overflow

### La aplicación desarrollada

La idea para esta primera parte era desarrollar un programa en C que cumpliera los requisitos del guion y que llevara dentro una función `win()` oculta a la que se pudiera saltar haciendo buffer overflow

En clase, el profesor comentó ejemplo que podiamos implementar y entre ellos, optamos por **gestor de biblioteca**: un programa de consola donde el usuario se registra, inicia sesión y gestiona una lista de libros. Permite dar de alta libros, listarlos, buscarlos por distintos criterios, modificarlos y borrarlos. Los usuarios y los libros se guardan entre ejecuciones en los ficheros `usuarios.dat` y `libros.dat`.

Para no gastar horas en la parte menos interesante del trabajo (hacer la TUI, persistencia en ficheros...), tiramos de herramientas de IA para generar el esqueleto base del `biblioteca.c`, algo que se nos recomendó tanto en clase como en el guión. Así pudimos dedicarle el tiempo real de la asignatura a lo que de verdad importaba: colocar con cuidado la vulnerabilidad en `buscar_libro()`, entender cómo retornar a `win()`, y sobre todo, tener todo claro antes de pasar a  la Parte 2, que es donde estaba el verdadero trabajo de análisis y de búsqueda de la vulnerabilidad sobre un binario que no era nuestro.

Para las pruebas en local dejamos registrado un usuario con credenciales `ssi` / `ssi`, que son las que usa también el exploit al navegar por los menús.

### La vulnerabilidad introducida en `buscar_libro()`

El problema está en la función `buscar_libro()`, en el momento que el usuario puede introducir texto para buscar. 

El buffer `criterio` reserva 64 bytes, pero el `fgets` admite hasta 256: si en el campo "texto a buscar" el usuario introduce una cadena mayor de 64 bytes, este exceso (overflow) pisa el EBP guardado y, justo por encima, la dirección de retorno. Como el binario se compila sin canario, nada detecta la modificación y cuando `buscar_libro()` termina y hace `ret` la CPU salta a la dirección que hayamos dejado (la función `win` en este caso).

### `win()`, la función oculta

La función `win()`, evidentemente la incluímos a propósito y no la llamamos desde ningún punto del flujo normal del programa: solo está compilada dentro del binario. Lo que hace la función es lo que pide el guion: abrir `./flag.txt` con `fopen` e imprimir su contenido con `fgets` y `printf`. Si el usuario consigue que `buscar_libro()` retorne a su dirección, la flag sale por pantalla.

### Compilación y protecciones

Como el binario que nos tocó es de 64 bits, en esta primera parte la hemos compilado en **32 bits** (según guión) Es por ello que en makefile hemos usado `-m32` acompañado de otras flags como `-fno-stack-protector` (quita el canario, si no, el overflow abortaría el programa antes del `ret`) y `-no-pie` (deja las direcciones fijas entre ejecuciones, si no, `win()` cambiaría de sitio y tendríamos que hacer otras cosas para ubicarla). Con estas opciones, la función que queremos ya está dentro del binario en una dirección fija y no tenemos que inyectar shellcode ni seguir otros métodos.

### Dirección de `win()` y tamaño del desbordamiento

La **dirección de `win()`** la sacamos haciendo `nm biblioteca | grep win`, que devuelve `0804994b T win`

El **offset hasta EIP** lo obtuvimos leyendo el prólogo de `buscar_libro()` con `objdump -d -M intel`. La instrucción `lea eax, [ebp-0x58]` justo antes de `fgets` indica que el buffer está a **88 bytes** por debajo del EBP guardado; en 32 bits, por encima del EBP guardado hay otros **4 bytes** con el EIP salvado. **88 + 4 = 92 bytes**

### Montaje del exploit

Con esos dos datos el payload se resume a `b"A" * 92 + struct.pack("<I", 0x0804994B)`: 92 bytes de relleno y la dirección de `win()` en *little-endian*. El resto del exploit en Python solo recorre los menús hasta el campo "texto a buscar" (bienvenida → login `ssi`/`ssi` → gestión de libros → buscar → por título → payload → ENTER que dispara el `ret`).

Para probarlo en local hemos lanzado el binario con `socat TCP-LISTEN:4242,reuseaddr,fork EXEC:./biblioteca` y en otra terminal, hemos lanzado el exploit con: `python3 exploit.py 127.0.0.1 4242`. El `ret` final de `buscar_libro` deja de volver al menú y salta a `win()`, que imprime `./flag.txt` por el socket.


## Parte 2 — Ataque remoto al servidor SMTP del profesor

### Analisis del binario a explotar

El binario que nos tocó es `smtp2.64.bin`. Lo primero que hicimos fue trastearlo un poco para ver en qué consistía, cómo funcionaba y demás: primero ejecutamos `file` para ver qué era, y después miramos las protecciones con `checksec`.

```
$ file smtp2.64.bin
smtp2.64.bin: ELF 64-bit LSB executable, x86-64, version 1 (SYSV),
statically linked, ..., not stripped
```

Un ELF de 64 bits. Que sea "not stripped" nos simplificaba el trabajo, porque los nombres de las funciones internas (`read_data`, `execute_cmd`, `start_smtp`...) se conservan y aparecen tal cual en el desensamblado.

```
$ checksec --file=smtp2.64.bin
Arch:     amd64-64-little
RELRO:    Partial RELRO
Stack:    Canary found
NX:       NX enabled
PIE:      No PIE
```

`checksec` indica que hay canario, pero esto no significa que todas las funciones lo comprueben. De hecho, luego vimos que la función vulnerable `read_data` no lo tiene, y eso es lo único que nos importaba para poder hacer el exploit. Además, las direcciones eran fijas igual que en la Parte 1.

El binario, por lo que fuimos viendo en el desensamblado, implementa un servidor SMTP muy básico. La lógica principal está en `start_smtp`, que va recibiendo comandos (`EHLO`, `MAIL FROM`, `RCPT TO`, `DATA`...) y, cuando llega `DATA`, llama a `read_data` para leer el cuerpo del mensaje.

Antes de meternos a buscar la vulnerabilidad, estuvimos un rato a **familiarizarnos con el binario**. Lo ejecutamos y probamos --help para ver un poco que comandos admitía y/o como funcionaban

```
$ ./smtp2.64.bin --help
```

Tras ver los comandos que admitía, los fuimos probando uno por uno (en local), más o menos en este orden:

```
HELO
EHLO
HELP
NOOP
VRFY
RSET
MAIL FROM:
RCPT TO:
DATA
QUIT
```

Nos centramos sobre todo en buscar **cuáles de ellos leían texto del usuario**. Ya que tras lo aprendido en la parte 1, estos son los candidatos naturales de esconder un buffer overflow

De entre todos los comandos, el que más datos leía del usuario era `DATA`: después de aceptarlo, el servidor se quedaba esperando a que le fuese enviando líneas hasta que llegara un `.` solo. Sabiendo todo esto, fuimos ya directos a mirar qué función del binario se encargaba de leer esas líneas introducidas por el usuario

### La vulnerabilidad: `scanf("%s")` sin tope

La vulnerabilidad está en `read_data`. Con `objdump -d -M intel`, se ven las tres líneas clave:

```
sub    rsp, 0x180              ; reserva 384 bytes de buffer
lea    rax, [rbp-0x180]        ; carga su dirección
call   __isoc99_scanf          ; scanf("%s", buf)
```

El problema está en el `scanf("%s", buf)`: el formato `%s` lee hasta encontrar un espacio en blanco y **no pone ningún límite de longitud**. Si mandamos un token lo bastante largo, el buffer de 384 bytes se desborda, y como `read_data` no comprueba si hay canario, el desbordamiento llega hasta la dirección de retorno guardada en la pila.

Como ya hemos dicho antes, `read_data` tiene un bucle que solo sale cuando la línea leída es exactamente `"."`, que se comprueba con `strcmp`. Nos dimos cuenta que si mandamos el desbordamiento sin más, `scanf` lo lee entero, pero como no coincide con `"."` la función vuelve al principio del bucle en lugar de hacer `ret`, y por tanto el salto no llega a ejecutarse. Este detalle nos terminó condicionando el principio del payload (nos dimos cuenta después de un rato probando manualmente cosas)

### Pasar de la vulnerabilidad a una shell remota

**Función objetivo.** Buscando por el desensamblado buscamos directamente `execute_cmd`, ya que nos diste la pista en el guión.

```
0000000000401b86 <execute_cmd>:
    401b86: push   rbp
    401b87: mov    rbp, rsp
    401b8a: lea    rax, [rip+0x9578f]    ; apunta a 0x497320
    401b94: call   <__libc_system>
```

En este punto, sabíamos que si conseguíamos que `read_data` retornara a `0x401b86`, obteníamos una shell remota directamente sobre la conexión TCP

**Cálculo del offset.** El offset hasta la dirección de retorno lo sacamos leyendo el prólogo de `read_data`:

`sub rsp, 0x180` → reserva **384 bytes** de buffer (`[rbp-0x180]`).
`push rbp` guarda **8 bytes** más por encima del buffer.

**384 + 8 = 392 bytes**

Lo comprobamos en `gdb` mandando 390 bytes de `A` y 8 bytes de `B` y poniendo un *breakpoint* en el `ret` de `read_data`. Al llegar ahí, `rsp` apuntaba a `0x4242424242424242`: Así, confirmamos que el offset que habíamos sacado era correcto

Como ya dijimos antes, el bucle de `read_data` solo sale cuando `strcmp(buf, ".") == 0`. La solución la sacamos entendiendo cómo funcionaba `strcmp`: **se detiene en el primer byte nulo**. Si empezábamos con `"."`, luego un `\0` y después todo el relleno, `strcmp` veia solo `"."` y daba la línea por buena; en cambio `scanf("%s", ...)` seguía leyendo hasta encontrar un espacio en blanco (que en el payload no aparece), así que el desbordamiento se escribe entero en el buffer. Una misma entrada nos servía a la vez para salir del bucle y sobreescribir la dirección de retorno.

**El problema de la alineación de pila.** La primera versión que hicimos del payload, no contemplamos este detalle y petaba con `SIGSEGV`.

```
"." + \0 + "A"*390 + p64(0x401b86)
```

Mirando el fallo con el `gdb` vimos que el fallo era dentro de `do_system`, concretamente en una instrucción `movaps`, y que en ese momento `rsp % 16 == 8`. Como no sabíamos nada sobre esto, decidimos preguntar a la IA y aprendimos que se trataba del típico problema de alineación de pila: la ABI exige que `rsp` esté alineado a 16 bytes antes de una llamada a función, porque instrucciones como `movaps` (que usa `system` por dentro) lo asumen; si no, la CPU dispara una excepción (como nos estaba ocurriendo)

La solución fue meter un pequeño *ret* entre medio: una instrucción `ret` suelta que encontramos en `_init`, en la dirección `0x401016`. Ese `ret` consumía 8 bytes extra de la pila, con lo que al entrar en `execute_cmd` la pila ya estaría alineada a 16 bytes y `system` nos dejó de dar problemas tras esta cambio

Nuestro **Payload final.** quedó:
 
```python
EXECUTE_CMD = 0x401b86
OFFSET      = 392
RET         = 0x401016   # gadget 'ret' para realinear la pila

payload = b"." + b"\x00" + b"A"*(OFFSET-2) + struct.pack("<QQ", RET, EXECUTE_CMD)
```

**Diálogo con SMTP.** Al igual que en la parte 1, antes de que el `scanf` vulnerable viera el payload, había que hacer la secuencia correcta para llegar a donde queremos. La secuencia mínima es `EHLO` + `MAIL FROM: <a@a.es>` + `RCPT TO: <b@b.es>` + `DATA` + una línea cualquiera (`x`) + payload. Un detalle que descubrimos al princpio cuando nos estábamos familiarizando con el binario era que después del `DATA` el binario consumía **una línea** con `fgets` antes de llegar al `scanf` vulnerable. Por eso enviamos una línea cualquiera (`x`) entre `DATA` y el payload.

### Entorno de pruebas y acceso a la máquina

Igual que en la primera parte, para probarlo en local lanzábamos el binario con `socat TCP-LISTEN:4455,reuseaddr,fork EXEC:./smtp2.64.bin` y en otra terminal, lanzábamos el exploit con: `python3 exploit.py 127.0.0.1 4455`.


De este modo teníamos una copia del servicio corriendo en nuestro propio puerto, con todo igual pero sin depender de la red de la universidad para cada prueba. El exploit lo lanzábamos con la IP y el puerto como argumentos:

La forma que usamos para llegar hasta ahí fue entrar por SSH en la máquina *dummy* (que sí está en la misma red del laboratorio) y lanzar el exploit desde ahí.


Ya con la shell abierta surgieron dos problemas puntuales. Al principio el primer comando se perdía: la shell arrancaba (el `breakpoint` en `system` mostraba el `vfork`) pero sin entrada, porque si enviamos el comando pegado al payload, `scanf` todavía lo tiene en su buffer de stdio y se lo "come" antes de que la shell recién creada pueda leerlo; lo arreglamos metiendo un `time.sleep` entre el payload y el primer comando. Y un `recv` sin timeout se quedaba bloqueado, porque el servidor no manda nada tras la línea `x` y la shell no cierra el socket; lo resolvimos poniendo un timeout al socket.

### Lanzamiento contra el servicio real y la flag

Contra el servicio real, el exploit abrió la shell sin problemas. Nuestra idea era cargar directamente la flag siguiendo la ruta que indicaba el guion (/flag/flag.txt)

Pero al intentarlo nos decía **"No such file or directory"**. Es decir, la ruta del guion no era la correcta en el servidor. Como ya teníamos la shell abierta sobre el socket, aprovechamos para explorar un poco el entorno con `ls` (para comprobar si se trataba de un error del guión o estábamos pasando algo por alto)

```

$ ls
ssi13_flag.txt
smtp2.64.bin
...
```

La flag no estaba en `/flag/`, sino en el **directorio de trabajo del propio binario**, en un fichero llamado `ssi13_flag.txt`. Ajustamos el `cat` a esa ruta y solucionamos el problema

```
$ cat ssi13_flag.txt
trabajo{ce2fb2852693ab1b55892a8ef4ea2697}
```


## Parte 3 — El exploit como módulo de Metasploit

### Planteamiento: qué hay que montar y por qué

Lo que pedía el enunciado era coger el exploit de la Parte 2 y empaquetarlo como un módulo de Metasploit compatible con **cualquier payload** (en particular, Meterpreter).

Aquí nos tocó meternos de lleno en terreno completamente nuevo: no habíamos tocado nunca Metasploit, no sabíamos qué era Meterpreter ni cómo se estructuraba un módulo de explotación, y palabras como *payload*, *mixin* o *command stager* no nos decían nada al principio. Así que tiramos directamente de **herramientas de IA** para que nos explicasen qué eran todas esas piezas y cómo encajaban entre sí, y a partir de ahí fuimos quedándonos con lo que de verdad necesitábamos aplicar en nuestro proyecto:

- **Qué es un módulo de Metasploit y por qué separa exploit y payload.** Un módulo divide en dos cosas lo que en nuestro exploit de la Parte 2 iba todo junto: por un lado el **exploit**, específico de este binario (el diálogo SMTP y el desbordamiento con offset 392), y por otro el **payload**, que es lo que se ejecuta una vez dentro y que elige quien usa el módulo con `set PAYLOAD`. En nuestro código, por tanto, solo tocamos la parte del exploit: la elección del payload queda del lado del usuario, y el mismo módulo sirve para una shell inversa, un *bind* o una sesión Meterpreter sin cambiar una línea.

- **Qué es Meterpreter.** Es básicamente un agente que se ejecuta en la víctima y ofrece una shell interactiva mucho más potente que una `/bin/sh` cruda: shell interactiva, subir y bajar ficheros, información del sistema, migración de procesos, etc. Como nuestra víctima es Linux x64, encaja con `linux/x64/meterpreter/reverse_tcp`. En el módulo lo conectamos declarando `Platform => 'linux'` y `Arch => [ARCH_X64]`, que es lo que le dice a Metasploit qué *payloads* son compatibles y por qué nos ofrece Meterpreter.

- **Qué es CmdStager y por qué nos hacía falta.** Este fue el concepto que más nos costó pillar. Nuestra vulnerabilidad, por el NX, no nos da "ejecución de código arbitrario": lo que nos da es una `/bin/sh` conectada al socket, es decir, **ejecución de comandos**. Meterpreter, en cambio, es un ELF nativo. El **CmdStager** es el puente entre las dos cosas: coge el ELF del payload, lo **trocea en una serie de comandos de shell** y los envía en orden a la víctima, que así reconstruye el binario en `/tmp`, le da permisos y lo lanza. Elegimos la variante `printf`, que vuelca el binario byte a byte con comandos del estilo `printf '\x7f\x45...' >> /tmp/XXXX`, porque no depende de que la víctima tenga `wget` o `curl` ni de que haya red saliente, justo lo que pide el enunciado sobre "no depender de configuraciones particulares del entorno".

Con esto claro, el módulo en Ruby nos acabó quedando básicamente como el exploit de la Parte 2 traducido, enganchado a las piezas que nos da el framework: hereda de `Msf::Exploit::Remote` y usa los *mixins* `Tcp` (para el socket) y `CmdStager` (para el puente anterior); define un *target* con las tres direcciones clave de la Parte 2 (offset 392, gadget `ret` `0x401016` y `execute_cmd` `0x401b86`); su método `exploit` abre la conexión, reproduce el mismo diálogo SMTP, envía el desbordamiento y, con la `/bin/sh` activa, llama a `execute_cmdstager(flavor: :printf)` para que el stager haga su trabajo; y `execute_command(cmd)` queda como un simple `sock.put(cmd + "\n")`, que es el "gancho" por el que el stager cuela cada fragmento a nuestra shell.

Al pasar el diálogo SMTP a Ruby nos topamos con un detalle que nos trajo un rato de cabeza: Ruby tiende a cerrar las líneas con `"\r\n"` en muchas funciones de red, pero el binario compara con `strcmp` contra cadenas terminadas en `"\n"`. El `\r` sobrante rompía la comparación y el `DATA` no se reconocía; en cuanto nos dimos cuenta, bastó con forzar `"\n"` a pelo.

### El módulo funcionando contra una copia local

Para la validación "en entorno limpio" que pide el enunciado montamos una instalación estándar de Metasploit, servimos el binario con `socat` y copiamos el módulo a `~/.msf4/modules/exploits/linux/smtp/`. Lanzándolo con `PAYLOAD = linux/x64/meterpreter/reverse_tcp`, el resultado fue una sesión Meterpreter completa:

```
[*] Command Stager progress - 100.00% done (806/806 bytes)
[*] Sending stage (3106788 bytes) to 127.0.0.1
[*] Meterpreter session 1 opened

meterpreter > getuid
Server username: Alvaro
meterpreter > sysinfo
Computer     : Mugica
OS           : Ubuntu 26.04 (Linux 7.0.0-48-generic)
Meterpreter  : x64/linux
```

## Final: dificultades, conclusiones y aprendizaje

Este trabajo no nos ha parecido difícil por la idea general —hacer un *ret2win* o un *ret2func* se entiende enseguida—, sino por los **pequeños detalles del entorno de ejecución** que no se ven hasta que te los encuentras. En la Parte 2 fueron varios: el truco de `"."+\x00`, al que llegamos leyendo cómo se comporta `strcmp`, para poder salir del bucle y a la vez desbordar la pila; la alineación de pila a 16 bytes de la ABI de AMD64, que nos obligó a meter un gadget `ret` para que `movaps` dejara de reventar a `system`; el buffer de stdio de `scanf` que se "comía" el primer comando y nos dejaba la shell ciega hasta que metimos un `sleep`; el `recv` colgado hasta que pusimos un timeout; y por último que la ruta de la flag no era la que decía el guion, así que hubo que localizarla con un `ls` sobre la propia shell. En la Parte 3, el detalle más molesto fue el `\r\n` con el que Ruby cierra sus líneas por defecto y que rompía el `strcmp` del `DATA`; una vez identificado, la solución era una sola letra.

La Parte 1, en cambio, fue con mucha diferencia la más sencilla de las tres, por una razón bastante obvia: la vulnerabilidad y la función `win()` las habíamos introducido nosotros mismos, así que sabíamos perfectamente qué atacar, dónde estaba y cómo llegar a ello. Pero, aun siendo sencilla, nos vino muy bien para asentar el concepto de buffer overflow en un escenario controlado —cómo se pisa la dirección de retorno, cómo se calcula un *offset* leyendo el prólogo, cómo se salta a una función concreta—. Cuando después tocó la Parte 2 y la 3, donde íbamos **a ciegas sobre un binario que no era nuestro**, no empezábamos de cero: ya sabíamos **qué teníamos que buscar, dónde buscarlo y cómo encajarlo**, aunque hubiera que adaptar cada paso al escenario real.

De la Parte 2 a la Parte 3, en cambio, el salto de dificultad fue **exponencial**. Pasamos de un exploit en Python que teníamos totalmente bajo control —y donde cada línea era código propio— a trabajar dentro de un framework de terceros con sus *mixins*, su separación entre exploit y payload y su forma particular de entregar el ELF con el *command stager*. Nos costó tanto que acabamos completando el módulo **muy cerca de la fecha límite de entrega del proyecto**, pero precisamente por el esfuerzo que exigió salimos de esta parte con una idea bastante clara de qué es Metasploit, cómo se piensa un módulo de explotación, cómo encajan los *payloads*, qué es Meterpreter y qué hueco cubre el *command stager* cuando la vulnerabilidad no te da más que ejecución de comandos. El módulo quedó validado en una instalación limpia de Metasploit con una sesión Meterpreter completa, que es lo que el guion pide explícitamente.

**Nunca habíamos hecho prácticamente nada parecido a esto**. Muchas de las ideas que aparecen a lo largo del trabajo nos han pillado de nuevas, y varias nos han costado bastante acabar de entender bien. Hubo momentos en los que leíamos y releíamos el desensamblado o la documentación sin sacar nada en claro hasta la tercera o la cuarta pasada. Precisamente por eso creemos que esta dificultad nos ha servido. Hemos tenido que repetir muchas pruebas que no salían a la primera y detenernos a entender detalles que al principio nos parecían caprichosos (la alineación, el `strcmp` con `\0`, el stager, el `\r\n`...), pero cada vez que una pieza encajaba sentíamos que **entendíamos algo nuevo de verdad**, no que marcábamos una casilla. Salimos del trabajo con una idea mucho más práctica y real de cómo funcionan la pila y el flujo de control de un programa, con algo de intuición sobre cómo se piensan los exploits reales y, sobre todo, con bastantes más ganas de seguir metiéndonos en este mundillo de las que teníamos al empezar.

En conjunto, ha sido lo más exigente y completo que hemos hecho hasta ahora en la asignatura y, al mismo tiempo, lo que más sensación de haber aprendido conceptos útiles y de verdad nos deja

