# 20261022-1707-wg-tool-in-image Ship the wg tool in the release image

- **status**: completed
- **priority**: P2
- **owner**: main/2026-10-22-newv
- **createdAt**: 2026-10-22 17:07

## Description

Operators inspect WireGuard with `wg show`, which the release image lacks;
on the newv host it took a helper container from another image. Add
Alpine's `wireguard-tools-wg` (68 KiB, `wg` only) to the runtime stage of
`Dockerfile.release`.

Acceptance: `docker exec <instance> wg show` works in the deployed image.

## ActiveForm

Adding the wg tool to the release image

## Dependencies

- **blocked by**: (none)
- **blocks**: (none)

## Notes

Approved by the user on 2026-10-22 17:07.

- complete: Dockerfile.release installs wireguard-tools-wg (commit 1326b7bd); docker exec nsp-newv-19731 wg show works on 156.146.56.201.
