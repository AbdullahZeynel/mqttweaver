# Security

## Report a vulnerability

Please report security problems privately through GitHub: open the **Security** tab of this repository and choose **Report a vulnerability**. Do not open a public issue for them.

Include the version or commit, the command you ran and what an attacker could do. Leave out captures, run folders and keys. The latest release and the `main` branch receive fixes.

Examples of what belongs here: traffic that leaves the isolated network, or a project file that runs code on the host.

## Intended use

MQTTWeaver contains modules that change readings, flood a topic, publish on the topic of another device and guess passwords. They act on the network that MQTTWeaver itself starts, which has no route to the outside. Use them only on systems you own or have permission to test.

Go files in `modules/` are compiled and run with the rights of your user. Read a module from someone else before you add it.

Run folders contain passwords and, for encrypted recordings, TLS keys. They are valid only for that run, but the captures can reveal the data you replayed.
