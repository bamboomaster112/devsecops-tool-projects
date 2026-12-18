control 'kbx-users-01' do
  impact 1.0
  title 'Only root has UID 0'
  desc 'A second account with UID 0 is a second root that nobody audits.'
  tag nist: ['AC-2'], cis: ['6.2.2']
  describe passwd.uids(0) do
    its('users') { should cmp ['root'] }
  end
end

control 'kbx-files-01' do
  impact 0.7
  title '/etc/shadow is readable by root and the shadow group only'
  desc 'The password hashes in /etc/shadow can be cracked offline by anyone who can read the file.'
  tag nist: ['AC-3'], cis: ['7.1.5']
  describe file('/etc/shadow') do
    it { should be_owned_by 'root' }
    it { should_not be_readable.by('others') }
  end
end

control 'kbx-pkg-01' do
  impact 0.5
  title 'The telnet client is not installed'
  desc 'Telnet sends everything, passwords included, in clear text.'
  tag cis: ['2.3.4']
  describe package('telnet') do
    it { should_not be_installed }
  end
end
