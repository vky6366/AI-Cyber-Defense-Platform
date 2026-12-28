'use strict';

(function () {
  var toggle = document.getElementById('nav-toggle');
  var links = document.getElementById('nav-links');
  if (toggle && links) {
    toggle.addEventListener('click', function () {
      var open = links.classList.toggle('open');
      toggle.setAttribute('aria-expanded', open ? 'true' : 'false');
    });
    links.querySelectorAll('a').forEach(function (a) {
      a.addEventListener('click', function () {
        links.classList.remove('open');
        toggle.setAttribute('aria-expanded', 'false');
      });
    });
  }

  var form = document.getElementById('demo-form');
  var msg = document.getElementById('lead-msg');
  var btn = document.getElementById('lead-submit');
  if (form) {
    form.addEventListener('submit', async function (e) {
      e.preventDefault();
      msg.className = 'form-msg';
      msg.textContent = '';
      var payload = {
        name: (document.getElementById('lead-name').value || '').trim(),
        email: (document.getElementById('lead-email').value || '').trim(),
        company: (document.getElementById('lead-company').value || '').trim(),
        role: (document.getElementById('lead-role').value || '').trim(),
        message: (document.getElementById('lead-message').value || '').trim(),
        source: 'website',
      };
      if (!payload.name || !payload.email) {
        msg.classList.add('err');
        msg.textContent = 'Please add your name and work email.';
        return;
      }
      btn.disabled = true;
      btn.textContent = 'Sending…';
      try {
        var res = await fetch('/api/v1/leads', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify(payload),
        });
        var data = null;
        try { data = await res.json(); } catch (err) { data = null; }
        if (!res.ok) {
          throw new Error((data && data.detail) || 'Something went wrong. Please email us directly.');
        }
        msg.classList.add('ok');
        msg.textContent = (data && data.message) || 'Thanks! We will get back to you within one business day.';
        form.reset();
      } catch (err) {
        msg.classList.add('err');
        msg.textContent = err.message || 'Could not send your request.';
      } finally {
        btn.disabled = false;
        btn.textContent = 'Request a demo';
      }
    });
  }
})();
