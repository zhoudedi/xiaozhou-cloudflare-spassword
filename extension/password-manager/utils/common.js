// 通用工具类
class PMCommon {
    // 检查元素是否可见
    static isElementVisible(element) {
        if (!element) return false;

        try {
            const rect = element.getBoundingClientRect();
            const style = window.getComputedStyle(element);

            return rect.width > 0 &&
                   rect.height > 0 &&
                   style.display !== 'none' &&
                   style.visibility !== 'hidden' &&
                   style.opacity !== '0' &&
                   !element.hidden;
        } catch (e) {
            return false;
        }
    }

    // HTML转义
    static escapeHtml(text) {
        if (typeof text !== 'string') {
            text = String(text);
        }
        const div = document.createElement('div');
        div.textContent = text;
        return div.innerHTML;
    }

    // 显示通知
    static showNotification(message, type = 'success') {
        const notification = document.createElement('div');
        notification.className = `pm-notification ${type}`;
        notification.textContent = message;

        document.body.appendChild(notification);

        setTimeout(() => notification.classList.add('show'), 100);

        notification.onclick = () => {
            notification.classList.remove('show');
            setTimeout(() => notification.remove(), 300);
        };

        setTimeout(() => {
            if(document.body.contains(notification)) {
               notification.classList.remove('show');
               setTimeout(() => {
                   if (document.body.contains(notification)) {
                       notification.remove()
                   }
               }, 300);
            }
        }, 4000);
    }

    // 复制到剪贴板
    static async copyToClipboard(text) {
        try {
            await navigator.clipboard.writeText(text);
            this.showNotification('📋 已复制到剪贴板', 'success');
            return true;
        } catch (error) {
            // 降级方案
            try {
                const textArea = document.createElement('textarea');
                textArea.value = text;
                textArea.style.position = 'fixed';
                textArea.style.left = '-999999px';
                textArea.style.top = '-999999px';
                document.body.appendChild(textArea);
                textArea.focus();
                textArea.select();

                const successful = document.execCommand('copy');
                document.body.removeChild(textArea);

                if (successful) {
                    this.showNotification('📋 已复制到剪贴板', 'success');
                    return true;
                } else {
                    throw new Error('Copy command failed');
                }
            } catch (fallbackError) {
                this.showNotification('📋 复制失败，请手动复制', 'warning');
                return false;
            }
        }
    }

    // 在给定范围内找最像用户名的那一个字段（打分制，排除搜索/验证码框）。
    // 以前是把页面上所有 text 输入框都当用户名填充，搜索框也会被填。
    static findUsernameField(scope = document) {
        const passwordField = this.findPasswordField(scope);
        const inputs = Array.from(scope.querySelectorAll('input')).filter(field =>
            field.type !== 'password' &&
            ['text', 'email', 'tel', ''].includes(field.type) &&
            this.isElementVisible(field) && !field.disabled && !field.readOnly
        );
        let best = null;
        let bestScore = -1;
        for (const field of inputs) {
            const name = (field.name || '').toLowerCase();
            const id = (field.id || '').toLowerCase();
            const placeholder = (field.placeholder || '').toLowerCase();
            const autocomplete = (field.autocomplete || '').toLowerCase();
            const labelText = (() => {
                const wrap = field.closest('label');
                if (wrap) return wrap.textContent.toLowerCase();
                if (field.id) {
                    const lab = document.querySelector(`label[for="${CSS.escape(field.id)}"]`);
                    if (lab) return lab.textContent.toLowerCase();
                }
                const control = field.closest('.MuiFormControl-root, .ant-form-item, .el-form-item');
                return control ? control.textContent.toLowerCase() : '';
            })();
            const hay = `${name} ${id} ${placeholder} ${autocomplete} ${labelText}`;
            if (/search|搜索|captcha|验证码|otp|one-time|verify|code/.test(hay) &&
                !/user|email|login|account|账号|邮箱|用户/.test(hay)) {
                continue;
            }
            let score = 0;
            if (autocomplete === 'username' || autocomplete === 'email') score += 50;
            if (field.type === 'email') score += 30;
            if (/user|email|login|account/.test(name + ' ' + id)) score += 30;
            if (/用户|邮箱|账号|手机|email|username|account/.test(placeholder + ' ' + labelText)) score += 20;
            if (passwordField) {
                const pos = field.compareDocumentPosition(passwordField);
                if (pos & Node.DOCUMENT_POSITION_FOLLOWING) score += 10;
                if (field.form && passwordField.form && field.form === passwordField.form) score += 15;
            }
            if (score > bestScore) { bestScore = score; best = field; }
        }
        return best;
    }

    // 在给定范围内找密码字段：优先 autocomplete=current-password，其次第一个可见的。
    static findPasswordField(scope = document) {
        const fields = Array.from(scope.querySelectorAll('input[type="password"]'))
            .filter(field => this.isElementVisible(field) && !field.disabled && !field.readOnly);
        return fields.find(f => (f.autocomplete || '').toLowerCase() === 'current-password') ||
               fields[0] || null;
    }

    static findAllUsernameFields() {
        const field = this.findUsernameField(document);
        return field ? [field] : [];
    }

    static findAllPasswordFields() {
        const field = this.findPasswordField(document);
        return field ? [field] : [];
    }

    // 触发输入事件
    static triggerInputEvents(field, value) {
        const events = [
            { type: 'focus', event: new FocusEvent('focus', { bubbles: true }) },
            { type: 'input', event: new InputEvent('input', { bubbles: true, data: value }) },
            { type: 'change', event: new Event('change', { bubbles: true }) },
            { type: 'keydown', event: new KeyboardEvent('keydown', { bubbles: true }) },
            { type: 'keyup', event: new KeyboardEvent('keyup', { bubbles: true }) }
        ];

        events.forEach(({ type, event }) => {
            try {
                field.dispatchEvent(event);
            } catch (e) {
                console.warn(`触发${type}事件失败:`, e);
            }
        });

        // React特殊处理
        try {
            if (field._valueTracker) {
                field._valueTracker.setValue('');
            }
        } catch (e) {
            console.warn('React特殊处理失败:', e);
        }
    }

    // 填充输入字段。React/Vue 受控组件要点：先重置 _valueTracker，
    // 再用原生 setter 设值，最后派发 input/change，框架才会认这次变化。
    // 以前顺序反了，填充后常被框架还原成空值。
    static fillInputField(field, value, fieldType) {
        if (!field || !value) return false;
        try {
            if (!this.isElementVisible(field) || field.disabled || field.readOnly) return false;
            field.focus();
            try {
                if (field._valueTracker) field._valueTracker.setValue('');
            } catch (e) { /* 非 React 页面忽略 */ }
            const descriptor = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value');
            if (descriptor && descriptor.set) {
                descriptor.set.call(field, value);
            } else {
                field.value = value;
            }
            field.dispatchEvent(new InputEvent('input', { bubbles: true, data: value, inputType: 'insertText' }));
            field.dispatchEvent(new Event('change', { bubbles: true }));
            if (field.value !== value) return false;
            field.style.backgroundColor = '#dcfce7';
            field.style.borderColor = '#10b981';
            setTimeout(() => {
                field.style.backgroundColor = '';
                field.style.borderColor = '';
            }, 2000);
            return true;
        } catch (error) {
            console.error(`填充${fieldType}字段异常:`, error);
            return false;
        }
    }

}

window.PMCommon = PMCommon;
