defmodule OrbitWeb.TruenasInstall do
  @moduledoc """
  The agent install snippet for TrueNAS SCALE.

  SCALE is Debian with systemd, so it runs the Linux agent, but it is an
  appliance: `/usr` is read-only and an update replaces the whole system
  image, `/etc/systemd/system` included. The stock Linux snippet
  (`/usr/local/orbit-agent`, a unit file under `/etc`) cannot work there.

  So on SCALE:

    * every file lives on a data pool, in `/mnt/<pool>/.orbit-agent` (the
      first pool that is not the boot pool; `ORBIT_POOL` overrides it)
    * `start.sh` there starts the supervisor as a transient systemd unit
      named `orbit-agent` (`systemd-run`): no unit file anywhere, and
      `journalctl -u orbit-agent` works as on every Linux host
    * a TrueNAS post-init command runs `start.sh` at boot. TrueNAS keeps
      it in its configuration database, which survives updates

  The agent finds its files through `AGENT_PATH` / `AGENT_CONFIG`, which
  `start.sh` sets.
  """

  @doc "The agent config's path, as the snippet's shell sees it."
  def config_path, do: ~S("$D/orbit-agent.conf")

  @doc "Find the pool, download the files, write `start.sh`."
  def download_cmds(base, insecure) do
    curl = if insecure, do: "curl -kfsSo", else: "curl -fsSo"

    head =
      String.trim_trailing(~S"""
      POOL="${ORBIT_POOL:-$(zpool list -H -o name | grep -v -e '^boot-pool$' -e '^freenas-boot$' | head -1)}"
      D="/mnt/$POOL/.orbit-agent"
      [ -n "$POOL" ] && [ -d "/mnt/$POOL" ] || echo "ERROR: no data pool found, set ORBIT_POOL and start again"
      mkdir -p "$D"
      """)

    Enum.join(
      [
        head,
        ~s|#{curl} "$D/orbit_agent.py" #{base}/api/agent/script-linux|,
        ~s|#{curl} "$D/run-agent.sh" #{base}/api/agent/run|,
        ~s|#{curl} "$D/check_mk_agent.linux" #{base}/api/agent/checkmk|,
        start_script(),
        ~S|chmod 755 "$D/run-agent.sh" "$D/check_mk_agent.linux"|
      ],
      "\n"
    )
  end

  # Unquoted EOF on purpose: $D is expanded while the file is written, so
  # start.sh carries the absolute paths. The root shell on SCALE is an
  # interactive zsh: no `!` (history expansion, so no shebang: the file is
  # run with `sh`) and no comment lines ("command not found: #") in the
  # snippet.
  defp start_script do
    String.trim_trailing(~S"""
    cat > "$D/start.sh" <<EOF
    systemctl stop orbit-agent >/dev/null 2>&1
    systemctl reset-failed orbit-agent >/dev/null 2>&1
    exec systemd-run --quiet --unit=orbit-agent --description="STYLiTE Orbit agent (supervisor)" -p Restart=always -p RestartSec=5 -p PrivateTmp=yes -E AGENT_PATH=$D/orbit_agent.py -E AGENT_CONFIG=$D/orbit-agent.conf $D/run-agent.sh
    EOF
    """)
  end

  @doc """
  Register the post-init command (once) and start the agent. A unit file
  left by the stock Linux snippet is removed first: `systemd-run` refuses a
  unit name that a file already defines.
  """
  def start_cmds do
    String.trim_trailing(~S"""
    systemctl disable --now orbit-agent >/dev/null 2>&1
    rm -f /etc/systemd/system/orbit-agent.service
    systemctl daemon-reload
    midclt call initshutdownscript.query | grep -q "$D/start.sh" || midclt call initshutdownscript.create "{\"type\":\"COMMAND\",\"command\":\"sh $D/start.sh\",\"when\":\"POSTINIT\",\"comment\":\"Orbit agent\"}" >/dev/null
    sh "$D/start.sh"
    journalctl -u orbit-agent -n 30 --no-pager
    """)
  end
end
