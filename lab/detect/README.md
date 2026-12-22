# Detection lab scripts

`lib.sh` is the guard that every detection test script sources before it does
anything. It refuses to continue unless all of these are set, and none has a
default:

- `GPUWARDEN_LAB=1`
- `GPUWARDEN_KUBECONFIG`: absolute path of the lab kubeconfig. The default
  kubeconfig, or a link to or copy of it, is refused.
- `GPUWARDEN_CONTEXT`: a context in that file
- `LAB_CIDRS`: private IPv4 ranges of the lab, needed when a script sends
  traffic to a sink

Scripts may only touch the namespaces `tenant-a`, `tenant-b` and
`gpuwarden-e4`. Cleanup deletes only objects with the label
`gpuwarden.brainiacs/detect=true`.

The guard cannot tell whether the cluster behind a kubeconfig is really a lab.
That is up to the person who sets the variables.

Test it without a cluster:

```sh
bash lab/detect/lib_selftest.sh
```
