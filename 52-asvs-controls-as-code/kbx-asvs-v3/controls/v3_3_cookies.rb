# ASVS 5.0.0 V3.3 Cookie Setup: the session cookie the login sets.
base = input('base_url')
level = input('asvs_level').to_i
login = lambda do
  http("#{base}/login", method: 'POST', data: 'user=alice',
       headers: { 'Content-Type' => 'application/x-www-form-urlencoded' })
end

control 'asvs-3.3.1' do
  impact 1.0
  title "Cookies are Secure and __Host-/__Secure- prefixed"
  desc 'Without Secure, a cookie also travels over plain HTTP, where anyone on the network can read it.'
  tag asvs: '5.0.0-3.3.1', level: 1, cwe: 614
  only_if('ASVS level 1 or higher') { level >= 1 }
  describe login.call do
    its('headers.Set-Cookie') { should match(/;\s*Secure(;|$)/i) }
    its('headers.Set-Cookie') { should match(/\A__(Host|Secure)-/) }
  end
end

control 'asvs-3.3.2' do
  impact 0.7
  title "Cookies set SameSite"
  desc 'SameSite=Lax or Strict stops the browser sending the session cookie on cross-site POSTs (CSRF).'
  tag asvs: '5.0.0-3.3.2', level: 2, cwe: 1275
  only_if('ASVS level 2 or higher') { level >= 2 }
  describe login.call do
    its('headers.Set-Cookie') { should match(/;\s*SameSite=(Lax|Strict)/i) }
  end
end

control 'asvs-3.3.3' do
  impact 0.5
  title "Cookies use the __Host- prefix"
  desc '__Host- cookies must be Secure, have Path=/ and no Domain, so no other host or subdomain can set or read them.'
  tag asvs: '5.0.0-3.3.3', level: 2, cwe: 1275
  only_if('ASVS level 2 or higher') { level >= 2 }
  describe login.call do
    its('headers.Set-Cookie') { should match(/\A__Host-/) }
    its('headers.Set-Cookie') { should_not match(/;\s*Domain=/i) }
  end
end

control 'asvs-3.3.4' do
  impact 1.0
  title "Session cookie is HttpOnly, token only in Set-Cookie"
  desc 'A script injected by XSS cannot read an HttpOnly cookie, unless the same token is also in a response body.'
  tag asvs: '5.0.0-3.3.4', level: 2, cwe: 1004
  only_if('ASVS level 2 or higher') { level >= 2 }
  describe login.call do
    its('headers.Set-Cookie') { should match(/;\s*HttpOnly/i) }
    its('body') { should_not match(/"token"/) }
  end
end
