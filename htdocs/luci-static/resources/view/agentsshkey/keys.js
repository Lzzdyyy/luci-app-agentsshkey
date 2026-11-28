'use strict';
'require view';
'require ui';

return view.extend({
  load: function() {
    return fetch(L.url('admin/services/agentsshkey/api'), { credentials: 'same-origin' })
      .then(function(r) { return r.json(); });
  },

  request: function(data) {
    return fetch(L.url('admin/services/agentsshkey/api'), {
      method: 'POST', credentials: 'same-origin',
      headers: { 'Content-Type': 'application/json', 'X-LuCI-Token': L.env.token },
      body: JSON.stringify(data)
    }).then(function(r) {
      return r.json().then(function(body) {
        if (!r.ok) throw new Error(body.error || _('Request failed'));
        return body;
      });
    });
  },

  render: function(data) {
    var self = this;
    var root = E('div', { 'class': 'cbi-map' });
    var rows = data.keys || [];
    var refresh = function() {
      return self.load().then(function(updated) { root.replaceWith(self.render(updated)); });
    };
    var status = function(key) {
      var cls = key.status === 'active' ? 'label label-success' : (key.status === 'expired' ? 'label label-warning' : 'label');
      return E('span', { 'class': cls }, [ key.status ]);
    };
    var table = E('table', { 'class': 'table cbi-section-table' }, [
      E('thead', {}, E('tr', {}, [
        E('th', {}, _('Name / Purpose')), E('th', {}, _('Fingerprint')),
        E('th', {}, _('Status')), E('th', {}, _('Created')),
        E('th', {}, _('Expires')), E('th', {}, _('Last Used')), E('th', {}, _('Actions'))
      ])),
      E('tbody', {}, rows.map(function(key) {
        var revoke = E('button', { 'class': 'btn cbi-button-negative' }, _('Revoke'));
        revoke.disabled = key.status !== 'active';
        revoke.addEventListener('click', function() {
          ui.showModal(_('Revoke SSH key?'), [
            E('p', {}, _('New SSH connections using this key will be rejected. Existing sessions remain connected.')),
            E('div', { 'class': 'right' }, [
              E('button', { 'class': 'btn', 'click': ui.hideModal }, _('Cancel')),
              E('button', { 'class': 'btn cbi-button-negative', 'click': function() {
                self.request({ action: 'revoke', id: key.id }).then(function() { ui.hideModal(); refresh(); })
                  .catch(function(e) { ui.addNotification(null, E('p', {}, e.message), 'error'); });
              } }, _('Revoke'))
            ])
          ]);
        });
        return E('tr', {}, [
          E('td', {}, key.label), E('td', {}, key.fingerprint || '—'),
          E('td', {}, status(key)), E('td', {}, new Date(key.created * 1000).toLocaleString()),
          E('td', {}, new Date(key.expires * 1000).toLocaleString()),
          E('td', {}, key.last_used ? new Date(key.last_used * 1000).toLocaleString() : _('Not recorded')),
          E('td', {}, revoke)
        ]);
      }))
    ]);
    var create = E('button', { 'class': 'btn cbi-button-action' }, _('Create SSH key'));
    create.addEventListener('click', function() {
      var label = E('input', { 'class': 'cbi-input-text', 'placeholder': _('e.g. backup-agent') });
      var lifetime = E('select', { 'class': 'cbi-input-select' }, [
        E('option', { 'value': '86400' }, _('1 day')),
        E('option', { 'value': '604800' }, _('7 days')),
        E('option', { 'value': '2592000' }, _('30 days')),
        E('option', { 'value': '7776000' }, _('90 days')),
        E('option', { 'value': '31536000' }, _('365 days'))
      ]);
      ui.showModal(_('Create SSH key'), [
        E('div', { 'class': 'alert-message warning' }, _('Private key delivery requires a trusted LuCI session. Prefer HTTPS; the private key is returned once and cannot be recovered.')),
        E('label', {}, [ _('Name / purpose'), label ]), E('label', {}, [ _('Validity'), lifetime ]),
        E('div', { 'class': 'right' }, [
          E('button', { 'class': 'btn', 'click': ui.hideModal }, _('Cancel')),
          E('button', { 'class': 'btn cbi-button-action', 'click': function() {
            self.request({ action: 'create', label: label.value, lifetime: lifetime.value }).then(function(result) {
              var secret = E('textarea', { 'readonly': '', 'rows': '8', 'class': 'cbi-input-text', 'style': 'width:100%;font-family:monospace' }, [ result.private_key ]);
              ui.showModal(_('Copy your private key now'), [
                E('div', { 'class': 'alert-message warning' }, _('This is the only time the private key can be read. Store it securely.')),
                secret,
                E('button', { 'class': 'btn cbi-button-action', 'click': function() {
                  if (navigator.clipboard && navigator.clipboard.writeText)
                    navigator.clipboard.writeText(result.private_key).catch(function() { secret.focus(); secret.select(); });
                  else { secret.focus(); secret.select(); }
                } }, _('Copy private key')),
                E('button', { 'class': 'btn', 'click': function() { ui.hideModal(); refresh(); } }, _('I saved it; close'))
              ]);
            }).catch(function(e) { ui.addNotification(null, E('p', {}, e.message), 'error'); });
          } }, _('Generate'))
        ])
      ]);
    });
    root.appendChild(E('h2', {}, _('Agent SSH Keys')));
    root.appendChild(E('p', {}, _('Manage SSH public keys used by agents to access this router. The router stores only public keys.')));
    root.appendChild(E('div', { 'class': 'right' }, create));
    root.appendChild(E('div', { 'class': 'alert-message notice' }, _('Expired keys are removed by a background check that runs once per minute. Expiration may be delayed by up to one minute; existing SSH sessions are not disconnected.')));
    root.appendChild(rows.length ? table : E('p', {}, _('No keys have been created yet.')));
    return root;
  }
});
