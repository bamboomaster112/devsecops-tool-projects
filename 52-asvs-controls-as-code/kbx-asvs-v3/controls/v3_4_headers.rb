# ASVS 5.0.0 V3.4 Browser Security Mechanism Headers: every response, errors included.
base = input('base_url')
level = input('asvs_level').to_i
paths = input('paths')
page = ->(path, headers = {}) { http("#{base}#{path}", headers: headers) }

control 'asvs-3.4.1' do
  impact 1.0
  title "HSTS on every response, max-age of a year or more"
  desc 'HSTS makes the browser use HTTPS for the site, so an attacker cannot downgrade the first request.'
  tag asvs: '5.0.0-3.4.1', level: 1, cwe: 523
  only_if('ASVS level 1 or higher') { level >= 1 }
  paths.each do |path|
    describe page.call(path) do
      its('headers.Strict-Transport-Security') do
        should satisfy('have a max-age of at least one year (31536000 s)') { |v| v.to_s[/max-age=(\d+)/i, 1].to_i >= 31_536_000 }
      end
      its('headers.Strict-Transport-Security') { should match(/includeSubDomains/i) } if level >= 2
    end
  end
end

control 'asvs-3.4.2' do
  impact 1.0
  title "CORS does not trust an untrusted Origin"
  desc 'Reflecting any Origin with credentials lets every website read the API as the signed-in user.'
  tag asvs: '5.0.0-3.4.2', level: 1, cwe: 942
  only_if('ASVS level 1 or higher') { level >= 1 }
  describe page.call('/api/me', 'Origin' => input('foreign_origin')) do
    its('headers.Access-Control-Allow-Origin') { should_not eq input('foreign_origin') }
  end
end

control 'asvs-3.4.3' do
  impact 0.7
  title "CSP on every response, object-src and base-uri 'none'"
  desc 'A CSP limits where scripts may come from, so an injected script tag does not run.'
  tag asvs: '5.0.0-3.4.3', level: 2, cwe: 693
  only_if('ASVS level 2 or higher') { level >= 2 }
  paths.each do |path|
    describe page.call(path) do
      its('headers.Content-Security-Policy') { should match(/object-src 'none'/) }
      its('headers.Content-Security-Policy') { should match(/base-uri 'none'/) }
    end
  end
end

control 'asvs-3.4.4' do
  impact 0.5
  title "X-Content-Type-Options: nosniff on every response"
  desc 'Without nosniff, a browser may run an uploaded or error response as script or HTML.'
  tag asvs: '5.0.0-3.4.4', level: 2, cwe: 116
  only_if('ASVS level 2 or higher') { level >= 2 }
  paths.each do |path|
    describe page.call(path) do
      its('headers.X-Content-Type-Options') { should cmp 'nosniff' }
    end
  end
end

control 'asvs-3.4.5' do
  impact 0.5
  title "Referrer-Policy on every response"
  desc 'The default sends the full URL to other sites in some browsers; tokens in URLs leak that way.'
  tag asvs: '5.0.0-3.4.5', level: 2, cwe: 116
  only_if('ASVS level 2 or higher') { level >= 2 }
  paths.each do |path|
    describe page.call(path) do
      its('headers.Referrer-Policy') { should match(/\A(no-referrer|same-origin|strict-origin|strict-origin-when-cross-origin)\z/) }
    end
  end
end

control 'asvs-3.4.6' do
  impact 0.7
  title "CSP frame-ancestors (X-Frame-Options does not count)"
  desc 'frame-ancestors stops other sites framing the app (clickjacking). ASVS 5.0 calls X-Frame-Options obsolete.'
  tag asvs: '5.0.0-3.4.6', level: 2, cwe: 1021
  only_if('ASVS level 2 or higher') { level >= 2 }
  paths.each do |path|
    describe page.call(path) do
      its('headers.Content-Security-Policy') { should match(/frame-ancestors/) }
    end
  end
end
