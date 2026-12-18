# SSH server settings, as written in /etc/ssh/sshd_config.
control 'kbx-ssh-01' do
  impact 1.0
  title 'SSH does not allow root to log in'
  desc 'Admins log in as themselves and use sudo, so every action has a name on it.'
  tag nist: ['AC-6(2)'], cis: ['5.1.20']
  describe sshd_config do
    its('PermitRootLogin') { should cmp 'no' }
  end
end

control 'kbx-ssh-02' do
  impact 0.7
  title 'SSH accepts keys only, not passwords'
  desc 'Passwords can be guessed and reused; keys cannot.'
  tag nist: ['IA-2'], cis: ['5.1.16']
  describe sshd_config do
    its('PasswordAuthentication') { should cmp 'no' }
  end
end

control 'kbx-ssh-03' do
  impact 0.3
  title 'SSH does not forward X11'
  desc 'A server has no display; X11 forwarding only adds attack surface.'
  tag cis: ['5.1.21']
  describe sshd_config do
    its('X11Forwarding') { should cmp 'no' }
  end
end
